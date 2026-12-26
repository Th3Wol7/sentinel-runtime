"""Incident timeline event model."""
from __future__ import annotations

from dataclasses import asdict, dataclass

# The event kinds the timeline reconstructs.
KINDS = {
    "process_created",
    "process_terminated",
    "library_loaded",
    "module_injected",
    "file_opened",
    "network_connection",
    "user_login",
    "privilege_escalation",
}


@dataclass
class Event:
    ts: float
    kind: str
    host: str
    subject: str  # "pid:comm" for host events, username for control-plane events
    detail: str = ""

    def as_dict(self) -> dict:
        return asdict(self)


def order(events: list[Event]) -> list[Event]:
    """Chronological, with a stable tiebreak so equal timestamps are deterministic."""
    return sorted(events, key=lambda e: (e.ts, e.kind, e.subject, e.detail))
