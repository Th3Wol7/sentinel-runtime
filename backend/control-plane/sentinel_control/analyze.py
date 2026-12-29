"""Server-side analysis of a user-submitted capture.

Turns an uploaded artifact into findings the dashboard renders, so the platform
*does* the work rather than only displaying it. Accepts:

  - a findings report (JSON list of findings)      -> isolated as unverified claims
  - the memory-parser's `--format json` recovery    -> correlated (with versions)
  - a bare loaded-modules snapshot (JSON list)       -> correlated
  - a raw memory artifact (/proc maps, ELF core,
    Windows minidump)                                -> parsed, then correlated

Correlation is version-aware (the parser now recovers dist-info versions) and can
use the live OSV feed (`online=True`) instead of the bundled offline feed.
Reachability is computed when an application **source archive** is supplied: the
call graph is built and each vulnerable function is checked for a path from an
entry point, yielding the same reachable/evidence a full pipeline run would.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import zipfile

from enum import Enum
from pathlib import Path

from .inventory import components
from sentinel_agent import evidence, vulns
from sentinel_reach import callgraph, reach
from sentinel_graph.build import build_graph


def default_feed():
    from importlib.resources import files
    return json.loads(files("sentinel_agent").joinpath("data/vulns.sample.json").read_text(encoding="utf-8"))


def findings_from_recovered(recovered, feed, online=False, source_dir=None, **options):
    return _correlate(recovered, feed, online, source_dir, **options)[1]


def _correlate(recovered, feed, online, source_dir, *, raw=None, mode="recovered",
               source_hash=None, snapshot=None):
    if not online and not feed.get("PyPI"):
        raise ValueError("Missing vulnerability feed")
    inventory = components(recovered, mode)
    executed = set(recovered.get("executed", []))
    if "acquired_at" in recovered:
        from datetime import datetime
        acquired = recovered["acquired_at"]
        if not isinstance(acquired, str) or datetime.fromisoformat(acquired.replace("Z", "+00:00")).tzinfo is None:
            raise ValueError("Expected a timestamp with time zone")
    target = recovered.get("target")
    if target is not None:
        if not isinstance(target, dict) or not all(isinstance(target.get(k), str) and target[k] for k in ("system", "process")):
            raise ValueError("Invalid target identity")
        if type(target.get("pid")) is not int or target["pid"] <= 0 or target["process"].lower().startswith("sentinel-"):
            raise ValueError("Invalid or collector target")
    context = recovered.get("context") or {}
    if not isinstance(context, dict) or not isinstance(context.get("criticality", ""), str):
        raise ValueError("Invalid workload context")
    if not all(type(context.get(k)) in (bool, type(None))
               for k in ("internet_exposed", "root", "privileged", "in_container")):
        raise ValueError("Invalid workload flags")
    if (executed or recovered.get("dynamic_imports")) and not target:
        raise ValueError("Execution or import evidence requires target identity")
    index = None
    if source_dir:
        graph = callgraph.build(source_dir)
        if not graph.module_nodes or graph.skipped:
            raise ValueError("No complete Python source graph available")
        index = reach.reachable(graph)
    matches = {}
    rows = []
    skipped = []
    for item in inventory:
        if item["kind"] != "distribution":
            continue
        dist, version = item["name"], item["version"]
        if not version or (not online and not re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", version)) or version == "unknown":
            skipped.append(dist)
            continue
        if online:
            try:
                records = snapshot[dist] if snapshot is not None else vulns.match_online(dist, version)
            except OSError as exc:
                raise ValueError("OSV unavailable. Analysis incomplete.") from exc
        else:
            records = vulns.match_offline(dist, version, feed)
        matches[dist] = records
        item["correlation"] = "matched" if records else "no_match"
        for record in records:
            functions = sorted(set(record.get("functions", [])))
            if online and not functions:
                ids = {record["id"], *record.get("aliases", [])}
                functions = sorted({fn for rule in vulns.match_offline(dist, version, feed)
                                    if rule["id"] in ids for fn in rule.get("functions", [])})
            calls = [fn for fn in functions if fn in executed and fn.split(".")[0] in item["trace_evidence"]]
            path = calls[:1] or None
            if not path and index:
                for fn in functions:
                    path = reach.path_to(fn, *index)
                    if path:
                        break
            rows.append({
                "load_evidence": item["load_evidence"], "component_ref": item["ref"],
                "context": context, "distribution": dist, "version": version, "cve": record["id"],
                "installed": item["installed"],
                "loaded": bool(item["loaded"]), "executed": bool(calls) or None,
                "aliases": record.get("aliases", []), "observed_calls": calls, "attribution_method": item["attribution"],
                "functions": functions, "reachable": True if path else False if index and functions else None,
                "evidence": path, "severity": record.get("severity", "MEDIUM"),
                "epss": record.get("epss"), "kev": record.get("kev"), "fixed_version": record.get("fixed"),
            })
    settings = {"mode": mode, "online": online, "feed_hash": evidence.digest(matches if online else feed),
                "source_hash": source_hash, "recovery_hash": evidence.digest(recovered)}
    settings["feed_scope"] = "recorded OSV matches" if online else (
        "sample rules" if feed == default_feed() else "supplied offline rules")
    if online:
        settings["symbol_rules_hash"] = evidence.digest(feed)
    meta = evidence.metadata(raw if raw is not None else recovered, settings, target,
                             recovered.get("acquired_at"), mode == "capture")
    findings = evidence.finalize(rows, meta)
    for finding in findings:
        if finding["executed"]:
            priority = "Fix before deployment"
            reason = "Observed a call to an advisory-listed function"
        elif finding["risk"] >= 70 or finding.get("kev"):
            priority = "Review before deployment"
            reason = "Known exploitation flag" if finding.get("kev") else "Runtime score at least 70"
        else:
            priority = "Review applicability"
            reason = "No observed advisory call and score below 70"
        finding.update(priority=priority, priority_reason=reason)
    findings.sort(key=lambda f: (not f["executed"], f["priority"] == "Review applicability", -f["risk"]))
    return inventory, findings, {
        **meta, "skipped_versions": skipped, "matched_rules": matches,
        "feed_scope": settings["feed_scope"],
        "attribution": "supplied" if target and meta["timestamp"] else "missing",
        "coverage": "partial" if skipped or not matches else "submitted versions only",
    }


class Artifact(Enum):
    CORE = "--core"
    DUMP = "--dump"
    MAPS = "--maps"


def artifact_kind(header: bytes) -> Artifact:
    if header.startswith(b"\x7fELF"):
        return Artifact.CORE
    if header.startswith(b"MDMP"):
        return Artifact.DUMP
    if re.match(rb"[0-9a-fA-F]+-[0-9a-fA-F]+\s+[r-][w-][x-][ps]", header):
        return Artifact.MAPS
    raise ValueError("Unsupported capture format")


def run_parser(path: str, parser: str = "sentinel-memory-parser") -> dict:
    with open(path, "rb") as stream:
        kind = artifact_kind(stream.read(128))
    exe = shutil.which(parser) or parser
    try:
        proc = subprocess.run([exe, kind.value, path, "--format", "json"], capture_output=True, text=True, timeout=120)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("Parser timed out") from exc
    except FileNotFoundError as e:
        raise RuntimeError("the memory-parser binary is not installed (build backend/memory-parser)") from e
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or "memory-parser failed")
    parsed = json.loads(proc.stdout)
    parsed["source"] = kind.name
    parsed.pop("pid", None)
    parsed["parser_hash"] = evidence.digest(Path(exe).read_bytes())
    return parsed


def extract_source(data: bytes, filename: str) -> str:
    """Extract an uploaded .zip or .tar.gz application source to a temp dir."""
    tmp = tempfile.mkdtemp(prefix="sentinel-src-")
    try:
        with tempfile.SpooledTemporaryFile() as bio:
            bio.write(data)
            bio.seek(0)
            if zipfile.is_zipfile(bio):
                with zipfile.ZipFile(bio) as z:
                    z.extractall(tmp)
            else:
                bio.seek(0)
                with tarfile.open(fileobj=bio) as t:
                    t.extractall(tmp, filter="data")
        return tmp
    except Exception as exc:
        shutil.rmtree(tmp, ignore_errors=True)
        raise ValueError("Invalid source archive") from exc


def analyze_bytes(data: bytes, feed: dict, filename: str = "", online: bool = False,
                  source: bytes | None = None, source_name: str = "", runner=run_parser, *, snapshot=None, build=None) -> dict:
    """Return inventory, findings and evidence for an uploaded artifact (+ optional source)."""
    src_dir = None
    try:
        if source:
            src_dir = extract_source(source, source_name)

        parsed = None
        try:
            parsed = json.loads(data)
        except Exception:
            parsed = None

        if isinstance(parsed, list) and parsed and all(isinstance(x, dict) and "cve" in x for x in parsed):
            if build is not None:
                raise ValueError("Comparison requires a runtime capture")
            return {"mode": "report", "inventory": [], "findings": [], "imported_claims": parsed, "recovered": None,
                    "metadata": evidence.metadata(data, {"mode": "unverified import"}), "verified": False}
        if isinstance(parsed, dict) and parsed.keys() & {"distributions", "python_top_level", "shared_objects", "versions"}:
            rec = parsed
            mode = "recovered"
        elif isinstance(parsed, list):
            rec = {"python_top_level": parsed}
            mode = "snapshot"
        else:
            suffix = os.path.splitext(filename)[1]
            with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tf:
                tf.write(data)
                tmp = tf.name
            try:
                rec = runner(tmp)
            finally:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
            mode = "capture"

        inventory, findings, meta = _correlate(
            rec, feed, online, src_dir, raw=data, mode=mode,
            source_hash=evidence.digest(source) if source else None, snapshot=snapshot,
        )
        target = meta["target"]
        subject = f"{target['system']}/{target['process']}@{target['pid']}" if target["pid"] else "unattributed"
        graph = build_graph(findings, app=subject)
        comparison = None
        if build is not None:
            from .drift import compare
            comparison = compare(build, inventory)
        return {"mode": mode, "comparison": comparison, "inventory": inventory, "graph": graph, "metadata": meta, "findings": findings, "recovered": rec,
                "reachability": src_dir is not None, "online": online}
    finally:
        if src_dir:
            shutil.rmtree(src_dir, ignore_errors=True)
