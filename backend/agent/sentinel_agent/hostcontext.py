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


def _listeners(tcp, inodes):
    """A network namespace includes sockets owned by other processes."""
    ports, wildcard = set(), False
    for line in tcp.splitlines():
        cols = line.split()
        if len(cols) < 10 or cols[3] != "0A" or cols[9] not in inodes:
            continue
        address, port = cols[1].split(":")
        ports.add(int(port, 16))
        wildcard |= address in ("00000000", "0" * 32)
    return sorted(ports), wildcard


def collect() -> dict:
    context = classify({"euid": os.geteuid() if hasattr(os, "geteuid") else None,
                        "in_container": _in_container()})
    context.update(ppid=os.getppid(), privileged=None, public_listener=None)
    if not hasattr(os, "geteuid"):
        context["root"] = None
    for key in ("pod", "namespace", "node", "cloud_instance", "cloud_provider", "cloud_account", "cloud_region", "cluster", "deployment"):
        value = os.environ.get("SENTINEL_" + key.upper())
        if value:
            context[key] = value
    try:
        with open("/proc/self/status", encoding="utf-8") as stream:
            context["privileged"] = _cap_sys_admin(stream.read())
        inodes = set()
        for fd in os.listdir("/proc/self/fd"):
            try:
                link = os.readlink("/proc/self/fd/" + fd)
            except FileNotFoundError:
                continue
            if link.startswith("socket:["):
                inodes.add(link[8:-1])
        if inodes:
            tables = []
            for name in ("tcp", "tcp6"):
                try:
                    with open("/proc/self/net/" + name, encoding="ascii") as stream:
                        tables.append(stream.read())
                except FileNotFoundError:
                    continue
            if tables:
                ports, wildcard = _listeners("\n".join(tables), inodes)
                context.update(ports=ports, public_listener=wildcard, port_source="process_socket_inode")
    except OSError:
        pass
    return context
