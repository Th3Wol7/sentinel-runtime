"""Resolve a container / Kubernetes pod to a host PID, so the memory parser can
read its `/proc/<pid>/maps` (or core dump) from the node.

Hybrid by design: the user picks the method, or `auto` tries them in order.

  - `docker`  — `docker inspect` the container, read `.State.Pid`.
  - `crictl`  — the CRI path (containerd / CRI-O): `crictl inspect`, read `.info.pid`.
  - `cgroup`  — no runtime CLI: scan `/proc/*/cgroup` for the container id.

Parsing is split from execution so it is unit-testable: the `_pid_from_*`
functions are pure, `resolve` injects a `runner` (defaults to subprocess).
"""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

METHODS = ("docker", "crictl", "cgroup")


def _pid_from_docker(inspect_output: str) -> int | None:
    """`docker inspect ID` -> [{"State": {"Pid": 1234}}]; 0/absent means not running."""
    data = json.loads(inspect_output)
    pid = (data[0].get("State") or {}).get("Pid") if data else None
    return int(pid) if pid else None


def _pid_from_crictl(inspect_output: str) -> int | None:
    """`crictl inspect ID` -> {"info": {"pid": 1234}}."""
    data = json.loads(inspect_output)
    pid = (data.get("info") or {}).get("pid")
    return int(pid) if pid else None


def _pid_from_cgroup_scan(cgroups: dict[int, str], container_id: str) -> int | None:
    """Lowest PID whose cgroup path contains the (possibly short) container id."""
    cid = container_id.lower()
    hits = [pid for pid, text in cgroups.items() if cid in text.lower()]
    return min(hits) if hits else None


def _scan_proc_cgroups(proc: Path = Path("/proc")) -> dict[int, str]:
    out: dict[int, str] = {}
    for entry in proc.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            out[int(entry.name)] = (entry / "cgroup").read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue  # process gone or not ours
    return out


def _run(runner, *cmd: str) -> str:
    return runner(list(cmd), capture_output=True, text=True, check=True).stdout


def resolve(ref: str, method: str = "auto", runner=subprocess.run) -> int:
    """Resolve a container id/name (or pod sandbox id) to a host PID.

    `method` is one of METHODS or "auto" (try each, first hit wins). Raises
    LookupError if nothing resolves.
    """
    if method not in (*METHODS, "auto"):
        raise ValueError(f"method must be auto|{'|'.join(METHODS)}")
    order = METHODS if method == "auto" else (method,)

    for m in order:
        try:
            if m == "docker":
                pid = _pid_from_docker(_run(runner, "docker", "inspect", ref))
            elif m == "crictl":
                pid = _pid_from_crictl(_run(runner, "crictl", "inspect", ref))
            else:
                pid = _pid_from_cgroup_scan(_scan_proc_cgroups(), ref)
        except (OSError, json.JSONDecodeError, subprocess.CalledProcessError, IndexError):
            pid = None  # method unavailable or container unknown — try the next one
        if pid:
            return pid
    raise LookupError(f"could not resolve container {ref!r} to a PID via {method}")


# A container id as it appears in a cgroup path (hex), for callers validating input.
CONTAINER_ID_RE = re.compile(r"^[0-9a-fA-F]{12,64}$")
