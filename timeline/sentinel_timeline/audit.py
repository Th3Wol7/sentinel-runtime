"""Turn the control plane's audit log into timeline events.

Consumes `sentinel-control`'s `/v1/audit` output (records of
`{ts, actor, action, target}`).
"""
from __future__ import annotations

from .events import Event


def from_audit(records: list[dict], host: str = "control-plane") -> list[Event]:
    events: list[Event] = []
    for r in records:
        action = r.get("action")
        ts = float(r.get("ts", 0.0))
        actor = r.get("actor", "?")
        if action == "login":
            role = r.get("target", "")
            events.append(Event(ts, "user_login", host, actor, f"role={role}"))
            if role == "admin":
                events.append(Event(ts, "privilege_escalation", host, actor, "admin session"))
    return events
