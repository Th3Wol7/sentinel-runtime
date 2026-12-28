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

from sentinel_agent import evidence, vulns
from sentinel_reach import callgraph, reach
from sentinel_graph.build import build_graph


def default_feed():
    from importlib.resources import files
    return json.loads(files("sentinel_agent").joinpath("data/vulns.sample.json").read_text(encoding="utf-8"))


def findings_from_recovered(recovered, feed, online=False, source_dir=None, *, raw=None, mode="recovered",
                            source_hash=None, snapshot=None, metadata=None):
    if not online and not feed.get("PyPI"):
        raise ValueError("Missing vulnerability feed")
    names = recovered.get("distributions", [])
    versions = recovered.get("versions", {})
    imports = recovered.get("python_top_level", [])
    executed = recovered.get("executed", [])
    for values in (names, imports, executed):
        if not isinstance(values, list) or not all(isinstance(x, str) for x in values):
            raise ValueError("Expected a list of names")
    if not isinstance(versions, dict) or not all(isinstance(v, str) for v in versions.values()):
        raise ValueError("Invalid version map")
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
    if executed and not target:
        raise ValueError("Execution evidence requires target identity")
    loaded = {x.lower().split(".")[0] for x in imports}
    aliases = recovered.get("imports_by_distribution", {})
    if not isinstance(aliases, dict) or not all(isinstance(v, list) and all(isinstance(x, str) for x in v)
                                                for v in aliases.values()):
        raise ValueError("Invalid import mapping")
    index = None
    if source_dir:
        graph = callgraph.build(source_dir)
        if not graph.module_nodes or graph.skipped:
            raise ValueError("No complete Python source graph available")
        index = reach.reachable(graph)
    matches = {}
    rows = []
    skipped = []
    for dist in sorted(set(names)):
        version = versions.get(dist, "")
        if not version or (not online and not re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", version)) or version == "unknown":
            skipped.append(dist)
            continue
        if online:
            records = snapshot[dist] if snapshot is not None else vulns.match_online(dist, version)
        else:
            records = vulns.match_offline(dist, version, feed)
        matches[dist] = records
        modules = aliases.get(dist, ["yaml" if dist.lower() == "pyyaml" else dist.lower().replace("-", "_")])
        for record in records:
            functions = sorted(record.get("functions", []))
            hit = next((fn for fn in functions if fn in executed), None)
            path = [hit] if hit else None
            if not path and index:
                for fn in functions:
                    path = reach.path_to(fn, *index)
                    if path:
                        break
            rows.append({
                "load_evidence": sorted(loaded.intersection(modules)),
                "context": context, "distribution": dist, "version": version, "cve": record["id"],
                "installed": True if recovered.get("inventory") is True else None,
                "loaded": bool(hit or loaded.intersection(modules)), "executed": bool(hit) or None,
                "functions": functions, "reachable": True if path else False if index and functions else None,
                "evidence": path, "severity": record.get("severity", "MEDIUM"),
                "epss": record.get("epss"), "kev": record.get("kev"), "fixed_version": record.get("fixed"),
            })
    settings = {"mode": mode, "online": online, "feed_hash": evidence.digest(matches if online else feed),
                "source_hash": source_hash, "recovery_hash": evidence.digest(recovered)}
    meta = evidence.metadata(raw if raw is not None else recovered, settings, target,
                             recovered.get("acquired_at"), mode == "capture")
    if metadata is not None:
        metadata.update(meta)
        metadata["skipped_versions"] = skipped
        metadata["matched_rules"] = matches
        metadata["feed_scope"] = "recorded online matches" if online else "supplied offline rules"
        metadata["attribution"] = "supplied" if target and meta["timestamp"] else "missing"
        metadata["coverage"] = "partial" if skipped or not names else "submitted versions only"
    return evidence.finalize(rows, meta)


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
                  source: bytes | None = None, source_name: str = "", runner=run_parser, *, snapshot=None) -> dict:
    """Return {mode, findings, recovered} for an uploaded artifact (+ optional source)."""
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
            return {"mode": "report", "findings": [], "imported_claims": parsed, "recovered": None,
                    "metadata": evidence.metadata(data, {"mode": "unverified import"}), "verified": False}
        if isinstance(parsed, dict) and ("distributions" in parsed or "python_top_level" in parsed):
            rec = parsed
            mode = "recovered"
        elif isinstance(parsed, list):
            rec = {"distributions": parsed, "python_top_level": parsed}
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

        meta = {}
        findings = findings_from_recovered(rec, feed, online, src_dir, raw=data, mode=mode,
                                           source_hash=evidence.digest(source) if source else None,
                                           snapshot=snapshot, metadata=meta)
        target = meta["target"]
        subject = f"{target['system']}/{target['process']}@{target['pid']}" if target["pid"] else "unattributed"
        graph = build_graph(findings, app=subject)
        return {"mode": mode, "graph": graph, "metadata": meta, "findings": findings, "recovered": rec,
                "reachability": src_dir is not None, "online": online}
    finally:
        if src_dir:
            shutil.rmtree(src_dir, ignore_errors=True)
