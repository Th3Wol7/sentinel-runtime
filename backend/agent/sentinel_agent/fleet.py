"""Fleet client: enroll with the control plane, heartbeat, and upload scans.

Reuses this package's recovery to report what's loaded. State (server URL, agent
id, token) lives in a small JSON file so the agent survives restarts.
"""
from __future__ import annotations

import argparse
import json
import time
import urllib.error
import urllib.request
from pathlib import Path

from . import __version__

DEFAULT_STATE = Path.home() / ".sentinel" / "agent.json"


def _request(method: str, url: str, headers: dict, body: dict | None = None) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={"Content-Type": "application/json", **headers})
    with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310 (operator-supplied URL)
        return json.loads(resp.read() or b"{}")


def load_state(path: Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def save_state(path: Path, state: dict) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state), encoding="utf-8")


def enroll(server: str, enroll_token: str, name: str) -> dict:
    out = _request(
        "POST", f"{server}/v1/enroll", {"X-Enroll-Token": enroll_token}, {"name": name, "version": __version__}
    )
    return {"server": server.rstrip("/"), "agent_id": out["agent_id"], "token": out["token"]}


def _auth(state: dict) -> dict:
    return {"Authorization": f"Bearer {state['token']}"}


def heartbeat(state: dict, status: str = "ok") -> dict:
    return _request(
        "POST",
        f"{state['server']}/v1/agents/{state['agent_id']}/heartbeat",
        _auth(state),
        {"version": __version__, "status": status},
    )


def upload_scan(state: dict, artifact: Path, previous=None, node=None):
    import os
    import socket
    import stat
    from .evidence import digest

    info = artifact.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > 16 * 1024 * 1024:
        raise ValueError("Expected a regular capture file up to 16 MiB")
    with artifact.open("rb") as stream:
        if not os.path.samestat(info, os.fstat(stream.fileno())):
            raise ValueError("Capture changed while opening")
        raw = stream.read(16 * 1024 * 1024 + 1)
    if len(raw) != info.st_size:
        raise ValueError("Incomplete capture")
    checksum = digest(raw)
    if previous == checksum:
        return checksum
    data = json.loads(raw)
    target = data.get("target", {})
    context = data.get("context") or {}
    local = target.get("system") == socket.gethostname()
    same_node = node and context.get("node") == node and context.get("pod") and target.get("system")
    if (not (local or same_node) or type(target.get("pid")) is not int
            or target["pid"] <= 0 or (local and target["pid"] == os.getpid())
            or not target.get("process") or target["process"].lower().startswith("sentinel-")):
        raise ValueError("Expected a separate local workload snapshot")
    if "node_packages" in data:
        loaded = [item["name"] for item in data["node_packages"]]
        installed = None
    else:
        loaded, installed = data["python_top_level"], len(data["distributions"])
    payload = {"loaded": loaded, "installed": installed,
               "version": __version__, "target": target, "acquired_at": data.get("acquired_at"),
               "evidence_hash": checksum, "capture_json": raw.decode("utf-8")}
    _request("POST", f"{state['server']}/v1/agents/{state['agent_id']}/results", _auth(state), payload)
    return checksum


def run(state: dict, interval: float, state_path: Path, scan_every: int = 10, artifact: Path | None = None,
        workload_dir: Path | None = None, node=None) -> None:
    """Heartbeat loop. Survives control-plane outages (retries); exits only when
    the control plane removes this agent. Honors 'upgrade' by logging it."""
    beat = 0
    sent = {}
    capture_error = False
    while True:
        try:
            resp = heartbeat(state, "capture_error") if capture_error else heartbeat(state)
        except urllib.error.HTTPError as exc:
            if exc.code == 401:
                Path(state_path).unlink(missing_ok=True)
                print("control plane no longer recognizes this agent; exiting")
                return
            print(f"heartbeat error {exc.code}; retrying")
            time.sleep(interval)
            continue
        except urllib.error.URLError as exc:
            print(f"control plane unreachable ({exc.reason}); retrying")
            time.sleep(interval)
            continue

        command = resp.get("command")
        if command and command.get("action") == "remove":
            Path(state_path).unlink(missing_ok=True)
            print("control plane removed this agent; exiting")
            return
        if command and command.get("action") == "upgrade":
            print(f"upgrade requested to version {command.get('version')} (current {__version__})")
        if workload_dir and beat % scan_every == 0:
            capture_error = False
            try:
                files = sorted(p for p in workload_dir.iterdir() if p.suffix == ".json")
            except OSError:
                capture_error = True
                files = []
            sent = {p: sent[p] for p in files if p in sent}
            for path in files:
                try:
                    sent[path] = upload_scan(state, path, sent.get(path), node)
                except (OSError, ValueError, KeyError, TypeError, AttributeError):
                    capture_error = True
                    print("Invalid or unavailable workload capture. Retrying on the next scan.")
        elif artifact and beat % scan_every == 0:
            try:
                upload_scan(state, artifact)
                capture_error = False
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                capture_error = True
                print("Capture read or upload failed. Retrying on the next scan.")
        beat += 1
        time.sleep(interval)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="sentinel-fleet", description="Enroll and report to the control plane.")
    p.add_argument("--state", default=str(DEFAULT_STATE))
    sub = p.add_subparsers(dest="cmd", required=True)

    e = sub.add_parser("enroll", help="register this agent with the control plane")
    e.add_argument("--server", required=True)
    e.add_argument("--enroll-token", required=True)
    e.add_argument("--name", default="agent")

    r = sub.add_parser("run", help="heartbeat + report on an interval")
    r.add_argument("--interval", type=float, default=30.0)

    inputs = r.add_mutually_exclusive_group()
    inputs.add_argument("--artifact", type=Path, help="cooperative target snapshot, otherwise heartbeat only")
    inputs.add_argument("--workload-dir", type=Path, help="watch a trusted directory of workload JSON snapshots")
    r.add_argument("--node", help="accept pod captures declaring this local Kubernetes node")
    once = sub.add_parser("once", help="one heartbeat and one target snapshot upload")
    once.add_argument("--artifact", type=Path, required=True)
    sub.add_parser("status", help="print saved enrollment")

    args = p.parse_args(argv)
    state_path = Path(args.state)

    if args.cmd == "enroll":
        state = enroll(args.server, args.enroll_token, args.name)
        save_state(state_path, state)
        print(f"enrolled as {state['agent_id']}")
        return 0

    try:
        state = load_state(state_path)
    except FileNotFoundError:
        raise SystemExit("not enrolled — run `sentinel-fleet enroll` first")

    if args.cmd == "status":
        print(f"server {state['server']}  agent {state['agent_id']}")
    elif args.cmd == "once":
        heartbeat(state)
        upload_scan(state, args.artifact)
        print("heartbeat + scan sent")
    elif args.cmd == "run":
        try:
            run(state, args.interval, state_path, artifact=args.artifact, workload_dir=args.workload_dir,
                scan_every=1 if args.workload_dir else 10, node=args.node)
        except urllib.error.HTTPError as exc:
            raise SystemExit(f"control plane rejected the agent: {exc.code}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
