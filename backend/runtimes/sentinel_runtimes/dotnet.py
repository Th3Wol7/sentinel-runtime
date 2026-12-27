""".NET: recover the assemblies an app depends on from its `*.deps.json`, which
the runtime ships next to the executable and uses to resolve every dependency."""
from __future__ import annotations


def parse_deps_json(obj: dict) -> list[dict]:
    out = []
    for key, meta in (obj.get("libraries") or {}).items():
        name, _, version = key.partition("/")
        out.append({"name": name, "version": version, "ecosystem": "NuGet", "type": (meta or {}).get("type", "")})
    return out


def components(obj: dict) -> list[dict]:
    # Package references are the real third-party dependencies (not the project itself).
    return [c for c in parse_deps_json(obj) if c.get("type") != "project"]
