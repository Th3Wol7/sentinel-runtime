"""Inventory of submitted evidence, independent of advisory coverage."""
import re
from collections import defaultdict

from sentinel_agent.evidence import digest


def normalized(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def components(rec, mode):
    versions = rec.get("versions", {})
    aliases = rec.get("imports_by_distribution", {})
    if not isinstance(versions, dict) or not all(isinstance(v, str) for v in versions.values()):
        raise ValueError("Invalid version map")
    if not isinstance(aliases, dict):
        raise ValueError("Invalid import mapping")
    names = rec.get("distributions", [])
    imports = rec.get("python_top_level", [])
    executed = rec.get("executed", [])
    native = rec.get("shared_objects", [])
    dynamic = rec.get("dynamic_imports", [])
    files = rec.get("module_files", {})
    strict = "module_files" in rec
    if not isinstance(files, dict):
        raise ValueError("Invalid module file evidence")
    for records in files.values():
        if not isinstance(records, list) or not records or not all(
            isinstance(r, dict) and isinstance(r.get("file"), str) and r["file"]
            and isinstance(r.get("sha256"), str) and re.fullmatch("[0-9a-f]{64}", r["sha256"])
            and type(r.get("hash_checked")) is bool for r in records
        ):
            raise ValueError("Invalid module file evidence")
    for values in (names, imports, executed, native, dynamic, list(versions), list(aliases), *aliases.values()):
        if not isinstance(values, list) or not all(isinstance(x, str) and x.strip() for x in values):
            raise ValueError("Expected a list of non-empty names")

    loaded = {x.split(".")[0] for x in imports}
    traced = {x.split(".")[0] for x in executed}
    dynamic_by_top = defaultdict(set)
    for name in dynamic:
        dynamic_by_top[name.split(".")[0]].add(name)
    observed = loaded | traced | dynamic_by_top.keys()
    if "" in observed:
        raise ValueError("Invalid module name")
    rows = []

    def add(kind, name, version, modules):
        evidence = {m: files[m] for m in sorted(modules) if m in files}
        method = "unresolved"
        if kind == "shared_object":
            method = "native_mapping"
        elif kind == "distribution":
            method = "metadata"
            if modules:
                method = "file_record" if strict else "supplied_alias" if normalized(name) in mapping else "name_inference"
        rows.append({"attribution": method, "files": evidence,
                     "dynamic_imports": sorted(n for m in modules for n in dynamic_by_top[m]),
                     "ref": digest([kind, name, version]), "kind": kind, "name": name, "version": version,
                     "installed": True if kind == "distribution" and rec.get("inventory") is True else None,
                     "loaded": True if modules & loaded or kind == "shared_object" else None,
                     "executed": True if modules & traced else None,
                     "load_evidence": sorted(modules & loaded),
                     "trace_evidence": sorted(modules & traced), "correlation": "unchecked"})

    # Bare snapshots identify modules only. Never resolve them against the server.
    if mode != "snapshot":
        names = set(names)
        groups = defaultdict(set)
        for name in sorted(names.union(versions)):
            groups[normalized(name)].add(name)
        owners = defaultdict(set)
        mapping = defaultdict(set)
        for dist, modules in aliases.items():
            mapping[normalized(dist)].update(modules)
        if strict and (set(files) != {m for values in mapping.values() for m in values}
                       or not mapping.keys() <= groups.keys() or not files.keys() <= observed):
            raise ValueError("Inconsistent module ownership")
        for key in groups:
            fallback = [] if strict else ["yaml" if key == "pyyaml" else key.replace("-", "_")]
            for module in mapping.get(key, fallback):
                owners[module].add(key)
        resolved = defaultdict(set)
        for module in observed:
            if strict and len(owners[module]) > 1:
                raise ValueError("Ambiguous file ownership")
            if len(owners[module]) == 1:
                resolved[next(iter(owners[module]))].add(module)
        for key, group in groups.items():
            candidates = {versions[n] for n in group if versions.get(n) and versions[n].lower() != "unknown"}
            if len(candidates) > 1:
                raise ValueError("Conflicting versions for a distribution")
            version = next(iter(candidates), None)
            name = min(group, key=lambda n: (n not in names, n))
            add("distribution", name, version, resolved[key])
        observed = {m for m in observed if len(owners.get(m, ())) != 1}
    for name in sorted(observed):
        add("module", name, None, {name})
    for name in sorted(set(native)):
        add("shared_object", name, None, set())
    return rows
