"""Plugin discovery: enumerate the target's registered entry points.

Python's plugin mechanism is `importlib.metadata` entry points (framework
plugins, CLI scripts, pytest/flask extensions, ...). These are dynamically
loaded and a static requirements list misses them, so we surface them here.
"""
from __future__ import annotations

from importlib import metadata


def discover(group: str | None = None) -> list[dict]:
    eps = metadata.entry_points()
    # Python 3.10+ returns an EntryPoints object with .select; older returns a dict.
    if hasattr(eps, "select"):
        selected = eps.select(group=group) if group else eps
    else:  # pragma: no cover - 3.9 fallback
        selected = eps.get(group, []) if group else [e for v in eps.values() for e in v]
    return [{"group": e.group, "name": e.name, "value": e.value} for e in selected]
