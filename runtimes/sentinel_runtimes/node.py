"""Node.js: recover the installed module tree from package-lock.json (lockfile
v1 and v2/v3)."""
from __future__ import annotations


def parse_package_lock(obj: dict) -> list[dict]:
    out: list[dict] = []
    if "packages" in obj:  # lockfile v2 / v3
        for path, meta in obj["packages"].items():
            if not path:  # "" is the root project
                continue
            name = path.split("node_modules/")[-1]
            out.append({"name": name, "version": (meta or {}).get("version", ""), "ecosystem": "npm"})
    elif "dependencies" in obj:  # lockfile v1
        def walk(deps: dict) -> None:
            for name, meta in deps.items():
                out.append({"name": name, "version": (meta or {}).get("version", ""), "ecosystem": "npm"})
                if isinstance(meta, dict) and meta.get("dependencies"):
                    walk(meta["dependencies"])

        walk(obj["dependencies"])
    return out
