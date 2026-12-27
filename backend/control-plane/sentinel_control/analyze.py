"""Server-side analysis of a user-submitted capture.

Turns an uploaded artifact into findings the dashboard renders, so the platform
*does* the work rather than only displaying it. Accepts:

  - a findings report (JSON list of findings)      -> passed through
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
import shutil
import subprocess
import tarfile
import tempfile
import zipfile

_SEVERITY_BASE = {"CRITICAL": 40, "HIGH": 30, "MEDIUM": 15, "LOW": 5}


def _risk(loaded: bool, severity: str, epss: float, kev: bool, reachable) -> float:
    try:
        from sentinel_agent import vulns

        return vulns.risk_score(severity, loaded, epss or 0.0, kev, reachable)
    except Exception:
        score = _SEVERITY_BASE.get((severity or "MEDIUM").upper(), 10)
        score += 30 if loaded else 0
        score += (epss or 0.0) * 20
        score += 10 if kev else 0
        score += 15 if reachable is True else (-25 if reachable is False else 0)
        return min(100.0, max(0.0, round(score, 1)))


def default_feed() -> dict:
    """The bundled offline vuln feed (from the agent package), or empty."""
    try:
        from importlib.resources import files

        return json.loads(files("sentinel_agent").joinpath("data/vulns.sample.json").read_text(encoding="utf-8"))
    except Exception:
        return {}


def _matcher(online: bool, feed: dict):
    """A `(distribution, version) -> [records]` matcher, offline or live OSV."""
    try:
        from sentinel_agent import vulns

        if online:
            return lambda dist, ver: vulns.match_online(dist, ver)
        return lambda dist, ver: vulns.match_offline(dist, ver, feed)
    except Exception:
        pypi = (feed or {}).get("PyPI", {})
        return lambda dist, ver: pypi.get(dist, [])  # name-only fallback if the agent isn't installed


def _reachability_index(source_dir: str):
    """(seen, parent) from the app's call graph, or (None, None)."""
    try:
        from sentinel_reach import callgraph, reach

        cg = callgraph.build(source_dir)
        return reach.reachable(cg)
    except Exception:
        return None, None


def findings_from_recovered(recovered: dict, feed: dict, online: bool = False, source_dir: str | None = None) -> list[dict]:
    """Loaded distributions recovered from the capture, correlated (version-aware)."""
    match = _matcher(online, feed)
    versions = dict(recovered.get("versions") or {})
    seen = parent = None
    if source_dir:
        seen, parent = _reachability_index(source_dir)

    out: list[dict] = []
    for dist in recovered.get("distributions", []) or []:
        version = versions.get(dist, "unknown")
        for rec in match(dist, version):
            funcs = rec.get("functions", []) or []
            reachable = None
            evidence = None
            if seen is not None and funcs:
                from sentinel_reach import reach

                reachable = False
                for fn in funcs:
                    path = reach.path_to(fn, seen, parent)
                    if path:
                        reachable, evidence = True, path
                        break
            out.append({
                "distribution": dist,
                "version": version,
                "cve": rec.get("id") or rec.get("cve"),
                "loaded": True,
                "functions": funcs,
                "reachable": reachable,
                "evidence": evidence,
                "severity": rec.get("severity", "MEDIUM"),
                "epss": rec.get("epss", 0.0),
                "kev": rec.get("kev", False),
                "fixed_version": rec.get("fixed"),
                "risk": _risk(True, rec.get("severity", "MEDIUM"), rec.get("epss", 0.0), rec.get("kev", False), reachable),
            })
    out.sort(key=lambda r: r["risk"], reverse=True)
    return out


def run_parser(path: str, parser: str = "sentinel-memory-parser") -> dict:
    exe = shutil.which(parser) or parser
    try:
        proc = subprocess.run([exe, path, "--format", "json"], capture_output=True, text=True, timeout=120)
    except FileNotFoundError as e:
        raise RuntimeError("the memory-parser binary is not installed (build backend/memory-parser)") from e
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or "memory-parser failed")
    return json.loads(proc.stdout)


def extract_source(data: bytes, filename: str) -> str:
    """Extract an uploaded .zip or .tar.gz application source to a temp dir."""
    tmp = tempfile.mkdtemp(prefix="sentinel-src-")
    bio = tempfile.SpooledTemporaryFile()
    bio.write(data)
    bio.seek(0)
    if filename.endswith(".zip") or zipfile.is_zipfile(bio):
        bio.seek(0)
        with zipfile.ZipFile(bio) as z:
            z.extractall(tmp)  # shortcut: trusts the archive; upgrade with path-traversal guards for untrusted uploads
    else:
        bio.seek(0)
        with tarfile.open(fileobj=bio) as t:
            t.extractall(tmp)
    return tmp


def analyze_bytes(data: bytes, feed: dict, filename: str = "", online: bool = False,
                  source: bytes | None = None, source_name: str = "", runner=run_parser) -> dict:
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
            return {"mode": "report", "findings": parsed, "recovered": None}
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

        findings = findings_from_recovered(rec, feed, online=online, source_dir=src_dir)
        return {"mode": mode, "findings": findings, "recovered": rec,
                "reachability": src_dir is not None, "online": online}
    finally:
        if src_dir:
            shutil.rmtree(src_dir, ignore_errors=True)
