"""Content-addressed evidence and shared scoring for analysis results."""
from __future__ import annotations

import hashlib
import json

from . import __version__, vulns

ENGINE = "2.4"
RULES = "runtime-2"


def digest(value):
    if not isinstance(value, bytes):
        value = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return hashlib.sha256(value).hexdigest()


def metadata(raw, settings, target=None, timestamp=None, memory=False):
    artifact = digest(raw)
    return {
        "sentinel_version": __version__, "engine_version": ENGINE, "ruleset_version": RULES,
        "configuration": settings, "configuration_hash": digest(settings), "evidence_hash": artifact,
        "raw_location": "sha256:" + artifact,
        "memory_artifact": artifact if memory else None,
        "runtime_artifact": None if memory else artifact,
        "target": target or {"system": None, "process": None, "pid": None},
        "timestamp": timestamp,
        "time_basis": "acquisition" if timestamp else "unknown",
    }


def finalize(rows, meta):
    for row in rows:
        if not all(row.get(k) for k in ("distribution", "version", "cve", "severity")):
            raise ValueError("Incomplete component or advisory identity")
        observed = row.get("executed") is True
        path = row.get("evidence") or []
        if (observed or row.get("reachable") is True) and not path:
            raise ValueError("Missing path evidence")
        method = "trace" if observed else "static path" if path else "version match"
        row["assessment"] = "attributed" if meta["timestamp"] and meta["target"].get("pid") else "unattributed"
        inputs = {k: row.get(k) for k in ("severity", "loaded", "epss", "kev", "reachable", "context")}
        scoring = vulns.breakdown(**inputs)
        if observed:
            scoring["points"]["execution"] = scoring["points"].pop("path")
        row.update(
            provenance=meta, detection_method=method, risk_inputs=inputs, risk_breakdown=scoring,
            risk=scoring["score"], confidence=(90 if observed else 75 if path else 60) if row["assessment"] == "attributed" else 30,
            steps=["component identification", "version correlation", method, RULES],
            recommendation="Verify target and patch applicability before remediation. No exploit proven.",
            states={"installed": row.get("installed"), "loaded": True if row["loaded"] else None,
                    "executed": True if observed else None,
                    "reachable": "observed" if observed else "inferred" if path else
                    "no_path_found" if row["reachable"] is False else "unknown", "exploitable": None},
        )
        row["finding_id"] = digest([meta["evidence_hash"], meta["configuration_hash"], meta["engine_version"], RULES,
                                    row.get("ecosystem", "PyPI"), row["distribution"], row["version"], row["cve"]])
    return sorted(rows, key=lambda r: (-r["risk"], r["finding_id"]))
