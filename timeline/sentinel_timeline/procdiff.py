"""Reconstruct host events by diffing two process-state snapshots.

A snapshot is `{"ts": float, "host": str, "procs": {pid: {...}}}` where each
process has `comm, ppid, uid, euid, maps[], fds[], conns[]`. Diffing two
snapshots yields the events that happened between them. Pure function — testable
with synthetic snapshots; `collect.py` builds real ones from /proc on Linux.
"""
from __future__ import annotations

from .events import Event


def _injected(path: str) -> bool:
    # A mapped, executable region with no real backing file is the classic
    # injected-code signature.
    return "(deleted)" in path or path.startswith("memfd:") or path.startswith("[anon")


def _who(pid: str, proc: dict) -> str:
    return f"{pid}:{proc.get('comm', '?')}"


def diff(old: dict, new: dict) -> list[Event]:
    host = new.get("host", "localhost")
    ts = float(new.get("ts", 0.0))
    o = old.get("procs", {})
    n = new.get("procs", {})
    events: list[Event] = []

    for pid, p in n.items():
        if pid not in o:
            events.append(Event(ts, "process_created", host, _who(pid, p), f"ppid={p.get('ppid', '?')}"))
            continue
        prev = o[pid]
        for lib in sorted(set(p.get("maps", [])) - set(prev.get("maps", []))):
            kind = "module_injected" if _injected(lib) else "library_loaded"
            events.append(Event(ts, kind, host, _who(pid, p), lib))
        for fd in sorted(set(p.get("fds", [])) - set(prev.get("fds", []))):
            events.append(Event(ts, "file_opened", host, _who(pid, p), fd))
        for conn in sorted(set(p.get("conns", [])) - set(prev.get("conns", []))):
            events.append(Event(ts, "network_connection", host, _who(pid, p), conn))
        if p.get("euid") == 0 and prev.get("euid") not in (0, None):
            events.append(Event(ts, "privilege_escalation", host, _who(pid, p), f"euid {prev.get('euid')} -> 0"))

    for pid, prev in o.items():
        if pid not in n:
            events.append(Event(ts, "process_terminated", host, _who(pid, prev)))

    return events
