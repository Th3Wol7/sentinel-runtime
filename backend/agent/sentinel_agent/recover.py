"""Runtime dependency recovery.

The MEM-SBOM insight: a static SBOM lists every *installed* package, but only a
subset is ever *loaded* into the interpreter at runtime. The loaded set is the
real attack surface. These functions stay pure (they take the installed map and
the loaded module names as arguments) so they can be tested without poking at a
live interpreter; `cli.py` wires in the real environment.
"""
from __future__ import annotations

import sys
from importlib import metadata


def installed_distributions() -> dict[str, str]:
    """Every installed distribution -> version (the static SBOM view)."""
    out: dict[str, str] = {}
    for dist in metadata.distributions():
        name = dist.metadata["Name"]
        if name:
            out[name] = dist.version or "unknown"
    return out


def _packages_to_distributions() -> dict[str, list[str]]:
    # packages_distributions() maps a top-level import name to its dist(s).
    # Added in Python 3.10; older interpreters just get an empty map and we
    # fall back to treating the dist name as the import name.
    fn = getattr(metadata, "packages_distributions", None)
    return fn() if fn else {}


def loaded_top_level(module_names: list[str]) -> set[str]:
    """Top-level import names present in a set of loaded module names."""
    return {name.split(".", 1)[0] for name in module_names if name and not name.startswith("_")}


def current_loaded_modules() -> list[str]:
    """Snapshot of what this interpreter has actually imported."""
    return list(sys.modules.keys())


def classify(
    installed: dict[str, str],
    loaded_modules: list[str],
    pkg_to_dist: dict[str, list[str]] | None = None,
) -> list[dict]:
    """Classify each installed distribution as LOADED or NOT_LOADED.

    NOT_LOADED packages are installed but never imported this run -> not part of
    the runtime attack surface, so their CVEs are far lower priority.
    """
    pkg_to_dist = _packages_to_distributions() if pkg_to_dist is None else pkg_to_dist
    loaded_names = loaded_top_level(loaded_modules)

    # Reverse map: distribution -> the import names it provides.
    dist_to_imports: dict[str, set[str]] = {}
    for import_name, dists in pkg_to_dist.items():
        for dist in dists:
            dist_to_imports.setdefault(dist, set()).add(import_name)

    results = []
    for dist, version in sorted(installed.items()):
        imports = dist_to_imports.get(dist) or {dist.replace("-", "_").lower()}
        is_loaded = bool(imports & {n.lower() for n in loaded_names})
        results.append(
            {
                "distribution": dist,
                "version": version,
                "status": "LOADED" if is_loaded else "NOT_LOADED",
                "import_names": sorted(imports),
            }
        )
    return results
