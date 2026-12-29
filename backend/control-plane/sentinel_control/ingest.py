"""Map pipeline outputs into searchable evidence.

Pure functions (testable); the `sentinel-ingest` CLI pushes the results to
`/v1/evidence/batch`. This is how findings (CVE/package), timeline events
(process/library), and multi-runtime components (package) become searchable.
"""
from __future__ import annotations

import re

# A memory address as it shows up in event details (module base, injection site).
_ADDR = re.compile(r"0x[0-9a-fA-F]{4,16}")

_PROCESS_EVENTS = {
    "process_created",
    "process_terminated",
    "privilege_escalation",
    "network_connection",
    "file_opened",
    "user_login",
}


def from_findings(findings: list[dict]) -> list[dict]:
    out = []
    for f in findings:
        if f.get("cve"):
            out.append({
                "kind": "cve",
                "key": f["cve"],
                "data": {"package": f.get("distribution"), "version": f.get("version"),
                         "risk_breakdown": f.get("risk_breakdown"), "loaded": f.get("loaded"),
                         "observed_calls": f.get("observed_calls"), "kev": f.get("kev"),
                         "risk": f.get("risk"), "reachable": f.get("reachable"),
                         "finding_id": f.get("finding_id"), "states": f.get("states"),
                         "artifact": (f.get("provenance") or {}).get("evidence_hash")},
            })
        if f.get("distribution"):
            out.append({
                "kind": "package",
                "key": f"{f['distribution']} {f.get('version', '')}".strip(),
                "data": {"loaded": f.get("loaded")},
            })
    return out


def from_events(events: list[dict]) -> list[dict]:
    out = []
    for e in events:
        kind, subject = e.get("kind"), e.get("subject", "")
        if kind in ("library_loaded", "module_injected"):
            out.append({"kind": "library", "key": e.get("detail", subject),
                        "data": {"event": kind, "host": e.get("host")}})
        elif kind in _PROCESS_EVENTS:
            out.append({"kind": "process", "key": subject,
                        "data": {"event": kind, "detail": e.get("detail"), "host": e.get("host")}})
        # Any address in the detail (injection site, module base) is searchable on its own.
        for addr in _ADDR.findall(e.get("detail", "") or ""):
            out.append({"kind": "memory_address", "key": addr,
                        "data": {"event": kind, "subject": subject, "host": e.get("host")}})
    return out


def from_components(components: list[dict]) -> list[dict]:
    return [
        {"kind": "package", "key": f"{c['name']} {c.get('version', '')}".strip(),
         "data": {"ecosystem": c.get("ecosystem")}}
        for c in components
    ]
