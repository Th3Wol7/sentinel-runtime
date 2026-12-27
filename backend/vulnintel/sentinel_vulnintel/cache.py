"""Tiny persistent file cache for the live feeds (OSV / EPSS / KEV).

Avoids hammering providers and gives a usable offline window: a cached value is
reused until its TTL expires. Values must be JSON-serializable.
"""
from __future__ import annotations

import json
import time
from pathlib import Path


def _load(path: Path) -> dict:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def get_or_fetch(path: str, key: str, ttl: float, fetch):
    """Return the cached value for `key` if fresh, else call `fetch()` and store it."""
    p = Path(path)
    cache = _load(p)
    entry = cache.get(key)
    if entry and entry.get("expires", 0) > time.time():
        return entry["value"]
    value = fetch()
    cache[key] = {"value": value, "expires": time.time() + ttl}
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(cache), encoding="utf-8")
    return value
