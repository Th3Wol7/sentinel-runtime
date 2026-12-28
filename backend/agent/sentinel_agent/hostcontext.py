"""Host-context signals for the runtime risk engine.

Turns raw process/host facts into the risk flags the score cares about:
internet-exposed, running as root, privileged container. `classify` is pure
(testable); `collect` reads them live from /proc on Linux.
"""
from __future__ import annotations

import os

# CAP_SYS_ADMIN is bit 21 of the capability bitmask — "root in a container".
_CAP_SYS_ADMIN = 1 << 21


def classify(signals: dict) -> dict:
    root = signals.get("euid") == 0
    privileged = bool(signals.get("cap_sys_admin"))
    return {
        "public_listener": bool(signals.get("public_listener")),
        "internet_exposed": signals.get("verified_internet_exposure"),
        "root": root,
        "privileged": privileged,
        "in_container": bool(signals.get("in_container")),
    }


def has_public_listener(proc_net_tcp: str) -> bool:
    """Any socket in LISTEN state (st=0A) bound to 0.0.0.0 — reachable off-host."""
    for line in proc_net_tcp.splitlines()[1:]:
        cols = line.split()
        if len(cols) < 4:
            continue
        local_addr, state = cols[1], cols[3]
        if state == "0A" and local_addr.split(":")[0] in ("00000000", "00000000000000000000000000000000"):
            return True
    return False


def _cap_sys_admin(status_text: str) -> bool:
    for line in status_text.splitlines():
        if line.startswith("CapEff:"):
            try:
                return bool(int(line.split()[1], 16) & _CAP_SYS_ADMIN)
            except ValueError:
                return False
    return False


def _in_container() -> bool:
    if os.path.exists("/.dockerenv"):
        return True
    try:
        cg = open("/proc/1/cgroup", encoding="utf-8").read()
        return any(k in cg for k in ("docker", "kubepods", "containerd", "libpod"))
    except OSError:
        return False


def collect() -> dict:
    """Live collection (Linux)."""
    try:
        tcp = open("/proc/net/tcp", encoding="utf-8").read()
        tcp += open("/proc/net/tcp6", encoding="utf-8").read()
    except OSError:
        tcp = ""
    try:
        status = open("/proc/self/status", encoding="utf-8").read()
    except OSError:
        status = ""
    return classify(
        {
            "euid": os.geteuid() if hasattr(os, "geteuid") else None,
            "public_listener": has_public_listener(tcp),
            "in_container": _in_container(),
            "cap_sys_admin": _cap_sys_admin(status),
        }
    )
