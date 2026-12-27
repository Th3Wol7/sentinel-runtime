"""Server-side analysis of a user-submitted capture.

Turns an uploaded artifact into findings the dashboard renders, so the platform
*does* the work rather than only displaying it. Accepts:

  - a findings report (JSON list of findings)      -> passed through
  - the memory-parser's `--format json` recovery    -> correlated
  - a bare loaded-modules snapshot (JSON list)       -> correlated
  - a raw memory artifact (/proc maps, ELF core,
    Windows minidump)                                -> parsed, then correlated

The heavy lifting on a raw artifact is done by the Rust `memory-parser` binary;
the correlation is pure Python here so it is testable without the binary.
Reachability is unknown from a capture alone (no source), so it is left null.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile

_SEVERITY_BASE = {"CRITICAL": 40, "HIGH": 30, "MEDIUM": 15, "LOW": 5}


def _risk(loaded: bool, severity: str, epss: float, kev: bool) -> float:
    score = _SEVERITY_BASE.get((severity or "MEDIUM").upper(), 10)
    score += 30 if loaded else 0
    score += (epss or 0.0) * 20
    score += 10 if kev else 0
    return min(100.0, max(0.0, round(score, 1)))


def default_feed() -> dict:
    """The bundled offline vuln feed (from the agent package), or empty."""
    try:
        from importlib.resources import files

        return json.loads(files("sentinel_agent").joinpath("data/vulns.sample.json").read_text(encoding="utf-8"))
    except Exception:
        return {}


def findings_from_recovered(recovered: dict, feed: dict) -> list[dict]:
    """Loaded distributions recovered from the capture, correlated against the feed."""
    pypi = (feed or {}).get("PyPI", {})
    out: list[dict] = []
    for dist in recovered.get("distributions", []) or []:
        for rec in pypi.get(dist, []):
            out.append({
                "distribution": dist,
                "version": recovered.get("versions", {}).get(dist, "unknown"),
                "cve": rec["id"],
                "loaded": True,
                "functions": rec.get("functions", []),
                "reachable": None,  # not knowable from a capture alone
                "evidence": None,
                "severity": rec.get("severity", "MEDIUM"),
                "epss": rec.get("epss", 0.0),
                "kev": rec.get("kev", False),
                "fixed_version": rec.get("fixed"),
                "risk": _risk(True, rec.get("severity", "MEDIUM"), rec.get("epss", 0.0), rec.get("kev", False)),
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


def analyze_bytes(data: bytes, feed: dict, filename: str = "", runner=run_parser) -> dict:
    """Return {mode, findings, recovered} for an uploaded artifact."""
    parsed = None
    try:
        parsed = json.loads(data)
    except Exception:
        parsed = None

    if isinstance(parsed, list) and parsed and all(isinstance(x, dict) and "cve" in x for x in parsed):
        return {"mode": "report", "findings": parsed, "recovered": None}
    if isinstance(parsed, dict) and ("distributions" in parsed or "python_top_level" in parsed):
        return {"mode": "recovered", "findings": findings_from_recovered(parsed, feed), "recovered": parsed}
    if isinstance(parsed, list):  # bare loaded-module-name snapshot
        rec = {"distributions": parsed, "python_top_level": parsed}
        return {"mode": "snapshot", "findings": findings_from_recovered(rec, feed), "recovered": rec}

    # Raw memory artifact: write to a temp file and run the parser.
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
    return {"mode": "capture", "findings": findings_from_recovered(rec, feed), "recovered": rec}
