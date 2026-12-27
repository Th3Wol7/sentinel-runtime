"""Build a process-state snapshot from /proc (Linux only, best-effort).

Each read is defensive: a process may vanish mid-scan, or a file may be
unreadable without privileges — those are skipped rather than fatal.
"""
from __future__ import annotations

import os
import time


def _status(pid: str) -> tuple[str, str]:
    ppid = euid = ""
    try:
        with open(f"/proc/{pid}/status", encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.startswith("PPid:"):
                    ppid = line.split()[1]
                elif line.startswith("Uid:"):
                    euid = line.split()[2]  # real, effective, saved, fs
    except OSError:
        pass
    return ppid, euid


def _maps(pid: str) -> list[str]:
    libs = set()
    try:
        with open(f"/proc/{pid}/maps", encoding="utf-8", errors="replace") as f:
            for line in f:
                path = " ".join(line.split()[5:])
                if path.endswith(".so") or ".so." in path or "(deleted)" in path or path.startswith("memfd:"):
                    libs.add(path)
    except OSError:
        pass
    return sorted(libs)


def _fds(pid: str) -> list[str]:
    out = set()
    try:
        for fd in os.listdir(f"/proc/{pid}/fd"):
            try:
                target = os.readlink(f"/proc/{pid}/fd/{fd}")
            except OSError:
                continue
            if target.startswith("/") and not target.startswith("/proc"):
                out.add(target)
    except OSError:
        pass
    return sorted(out)


def snapshot(host: str | None = None) -> dict:
    procs = {}
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            comm = open(f"/proc/{pid}/comm", encoding="utf-8").read().strip()
        except OSError:
            continue
        ppid, euid = _status(pid)
        procs[pid] = {
            "comm": comm,
            "ppid": ppid,
            "euid": int(euid) if euid.isdigit() else None,
            "maps": _maps(pid),
            "fds": _fds(pid),
            "conns": [],  # socket->pid correlation is future work; left empty live
        }
    return {"ts": time.time(), "host": host or os.uname().nodename, "procs": procs}
