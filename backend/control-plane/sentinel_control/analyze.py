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

from datetime import datetime
from enum import Enum
from pathlib import Path

from .inventory import components
from . import intelligence
from sentinel_agent import evidence, vulns
from sentinel_reach import callgraph, reach
from sentinel_graph.build import build_graph
from sentinel_graph.runtime import runtime_graph


def default_feed():
    from importlib.resources import files
    return json.loads(files("sentinel_agent").joinpath("data/vulns.sample.json").read_text(encoding="utf-8"))


def findings_from_recovered(recovered, feed, online=False, source_dir=None, **options):
    return _correlate(recovered, feed, online, source_dir, **options)[1]


def _correlate(recovered, feed, online, source_dir, *, raw=None, mode="recovered",
               source_hash=None, snapshot=None, legacy=False, receipt=None):
    if not online and not isinstance(feed.get("PyPI"), dict):
        raise ValueError("Missing vulnerability feed")
    inventory = components(recovered, mode)
    executed = set(recovered.get("executed", []))
    acquired = None
    if "acquired_at" in recovered:
        stamp = recovered["acquired_at"]
        if isinstance(stamp, str):
            acquired = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
        if not acquired or acquired.tzinfo is None:
            raise ValueError("Expected a timestamp with time zone")
    target = recovered.get("target")
    if target is not None:
        if not isinstance(target, dict) or not all(isinstance(target.get(k), str) and target[k] for k in ("system", "process")):
            raise ValueError("Invalid target identity")
        if "instance_id" in target and (not isinstance(target["instance_id"], str)
                                        or not re.fullmatch(r"[a-f0-9]{64}", target["instance_id"])):
            raise ValueError("Invalid workload instance")
        if any(target.get(key) is not None and not isinstance(target[key], str) for key in ("container_id", "started_at")):
            raise ValueError("Invalid workload metadata")
        if target.get("started_at"):
            start = datetime.fromisoformat(target["started_at"].replace("Z", "+00:00"))
            if start.tzinfo is None or acquired is None or start > acquired:
                raise ValueError("Invalid process start time")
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
    frozen = not online and "osv_versions" in feed
    matches = {}
    checked = []
    rows = []
    skipped = []
    for item in inventory:
        if item["kind"] != "distribution":
            continue
        if item.get("ecosystem") != "PyPI":
            if frozen and item["version"] and (item["ecosystem"] == "npm" or item["attribution"] == "jvm_maven_metadata"):
                key = item["ecosystem"] + ":" + item["name"]
                records = feed["osv_versions"].get(key, {}).get(item["version"])
                if records is not None:
                    matches[item["ref"]] = records
                    item.pop("unchecked_reason", None)
                    item["correlation"] = "matched" if records else "no_match"
                    checked.append(item)
                else:
                    item["unchecked_reason"] = "version absent from OSV snapshot"
            continue
        dist, version = item["name"], item["version"]
        if vulns.version_key(version) is None:
            skipped.append(dist)
            item["unchecked_reason"] = "missing version" if not version else "vendor or unsupported version"
            continue
        if online:
            try:
                records = snapshot[dist] if snapshot is not None else vulns.match_online(dist, version)
            except OSError as exc:
                raise ValueError("OSV unavailable. Analysis incomplete.") from exc
        elif frozen:
            records = feed["osv_versions"].get(vulns.normalize(dist), {}).get(version)
            if records is None:
                item["unchecked_reason"] = "version absent from OSV snapshot"
                continue
        else:
            records, reason = vulns.assess_offline(dist, version, feed)
            if reason:
                item["unchecked_reason"] = reason
                continue
        matches[dist] = records
        item["correlation"] = "matched" if records else "no_match"
        checked.append(item)
    if online and snapshot is None:
        intelligence.enrich(matches)
    for item in checked:
        dist, version = item["name"], item["version"]
        runtime = item["ecosystem"] != "PyPI"
        for record in matches[item["ref"] if runtime else dist]:
            functions = sorted(set(record.get("functions", [])))
            if not runtime and (online or frozen) and not functions:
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
                **({"ecosystem": item["ecosystem"]} if runtime else {}),
                "installed": item["installed"],
                "loaded": bool(item["loaded"]), "executed": bool(calls) or None,
                **({} if legacy else {"intelligence": intelligence.details(record, online or frozen)}),
                "aliases": record.get("aliases", []), "observed_calls": calls, "attribution_method": item["attribution"],
                "functions": functions, "reachable": True if path else False if index and functions else None,
                "evidence": path, "severity": record.get("severity", "MEDIUM"),
                "epss": record.get("epss"), "kev": record.get("kev"), "fixed_version": record.get("fixed"),
            })
    settings = {"mode": mode, "online": online, "feed_hash": evidence.digest(matches if online else feed),
                "source_hash": source_hash, "recovery_hash": evidence.digest(recovered)}
    settings["feed_scope"] = "recorded OSV matches" if online else (
        "sample rules" if feed == default_feed() else "supplied offline rules")
    if frozen:
        settings["feed_scope"] = "OSV snapshot " + feed["synced_at"]
    if not matches and ("node_packages" in recovered or "java_packages" in recovered or "runtime_packages" in recovered):
        settings["feed_scope"] = "inventory only"
    if online:
        settings["symbol_rules_hash"] = evidence.digest(feed)
    meta = evidence.metadata(raw if raw is not None else recovered, settings, target,
                             recovered.get("acquired_at"), mode == "capture")
    if receipt is not None:
        from sentinel_agent.receipt import verify
        verify(receipt, raw)
        meta["collector_receipt"] = receipt
    if legacy:
        meta["engine_version"] = "2.3"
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
    unchecked = {item["ref"]: item["unchecked_reason"] for item in inventory if item.get("unchecked_reason")}
    return inventory, findings, {
        "unchecked_packages": unchecked,
        "advisory_coverage": "none" if not matches else "partial" if unchecked else "submitted versions only",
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
                    if len(z.filelist) > 4096 or sum(m.file_size for m in z.filelist) > 64 * 1024**2:
                        raise ValueError("Source archive exceeds limits")
                    z.extractall(tmp)
            else:
                bio.seek(0)
                with tarfile.open(fileobj=bio) as t:
                    total = 0
                    for i, member in enumerate(t):
                        total += member.size
                        if i >= 4096 or total > 64 * 1024**2 or not (member.isfile() or member.isdir()):
                            raise ValueError("Invalid source archive member")
                        t.extract(member, tmp, filter="data")
        return tmp
    except Exception as exc:
        shutil.rmtree(tmp, ignore_errors=True)
        raise ValueError("Invalid source archive") from exc


def analyze_bytes(data: bytes, feed: dict, filename: str = "", online: bool = False,
                  source: bytes | None = None, source_name: str = "", runner=run_parser, *, snapshot=None, build=None, legacy=False, receipt=None) -> dict:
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
        if isinstance(parsed, dict) and ("node_packages" in parsed or "java_packages" in parsed or "runtime_packages" in parsed):
            if build is not None or source is not None or online:
                raise ValueError("Java and CommonJS snapshots support inventory only")
            rec, mode = parsed, "recovered"
        elif isinstance(parsed, dict) and parsed.keys() & {"distributions", "python_top_level", "shared_objects", "versions"}:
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
            source_hash=evidence.digest(source) if source else None, snapshot=snapshot, legacy=legacy, receipt=receipt,
        )
        target = meta["target"]
        subject = f"{target['system']}/{target['process']}@{target['pid']}" if target["pid"] else "unattributed"
        graph = (build_graph(findings, app=subject) if legacy else
                 runtime_graph(inventory, findings, meta, rec.get("context") or {}))
        comparison = None
        if build is not None:
            from .drift import compare
            comparison = compare(build, inventory)
        return {"mode": mode, "comparison": comparison, "inventory": inventory, "graph": graph, "metadata": meta, "findings": findings, "recovered": rec,
                "reachability": src_dir is not None, "online": online}
    finally:
        if src_dir:
            shutil.rmtree(src_dir, ignore_errors=True)
