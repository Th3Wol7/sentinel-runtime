"""Authenticate an agent's observation separately from workload-supplied fields."""
import hmac
import json
import os
from pathlib import Path
import socket
import sys

from .evidence import digest


def _mac(secret, agent, artifact, binding):
    key = bytes.fromhex(secret)
    if len(key) != 32:
        raise ValueError("Expected a 32-byte agent key")
    message = json.dumps(["sentinel-receipt-v1", agent, artifact, binding], separators=(",", ":"))
    return hmac.digest(key, message.encode(), "sha256").hex()


def issue(agent, artifact, target):
    path = os.getenv("SENTINEL_SIGNING_KEY")
    if not path:
        return None
    binding = "self-reported target"
    if sys.platform.startswith("linux") and target["system"] == socket.gethostname() and target.get("started_at"):
        from .capture import _started_at
        started = _started_at(target["pid"])
        if started is not None:
            if target["started_at"] != started:
                raise ValueError("Local process start mismatch")
            binding = "local PID and start time matched"
    secret = Path(path).read_text().strip()
    return {"agent": agent, "binding": binding, "artifact": artifact,
            "mac": _mac(secret, agent, artifact, binding)}


def verify(receipt, raw, agent=None):
    path = os.getenv("SENTINEL_AGENT_KEYS")
    if not path or not isinstance(receipt, dict) or set(receipt) != {"agent", "binding", "artifact", "mac"}:
        raise ValueError("Missing collector receipt or keyring")
    identity = receipt["agent"]
    if receipt["binding"] not in ("local PID and start time matched", "self-reported target"):
        raise ValueError("Invalid process binding")
    if not isinstance(identity, str) or (agent is not None and agent != identity):
        raise ValueError("Wrong collector")
    keys = json.loads(Path(path).read_bytes())
    artifact = digest(raw)
    if (identity not in keys or receipt["artifact"] != artifact or not isinstance(receipt["mac"], str)
            or not hmac.compare_digest(receipt["mac"], _mac(keys[identity], identity, artifact, receipt["binding"]))):
        raise ValueError("Invalid collector receipt")
