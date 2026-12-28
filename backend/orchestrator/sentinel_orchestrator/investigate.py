"""Wire the components into one verdict per vulnerability.

loaded? (agent / memory-parser) -> vulnerable? (agent CVE feed) ->
reachable? (reachability engine) -> runtime risk score (agent).

A critical CVE on a package that is loaded but whose vulnerable function is not
reachable scores *below* a lesser CVE that is loaded AND reachable — that
re-ranking is the whole point.
"""
from __future__ import annotations

from sentinel_agent import evidence as provenance, recover, vulns
from pathlib import Path
from sentinel_reach import callgraph, reach


def merge_modules(*lists: list[str] | None) -> list[str]:
    """Union loaded-module lists from multiple recovery sources, de-duplicated."""
    out: set[str] = set()
    for lst in lists:
        if lst:
            out.update(lst)
    return sorted(out)


def investigate(
    installed: dict[str, str],
    loaded: list[str],
    feed: dict,
    source_dir: str | None = None,
    pkg_to_dist: dict[str, list[str]] | None = None,
    executed: set[str] | None = None,
    context: dict | None = None,
    components: list[dict] | None = None,
    comp_feed: dict | None = None,
    artifact: bytes | None = None,
    target: dict | None = None,
    acquired_at: str | None = None,
    memory: bool = False,
) -> list[dict]:
    aliases = pkg_to_dist if pkg_to_dist is not None else {"yaml": ["pyyaml"]}
    classified = recover.classify(installed, loaded, aliases)
    source = {}

    seen = parent = None
    if source_dir:
        cg = callgraph.build(source_dir)
        if cg.skipped or not cg.module_nodes:
            raise ValueError("Incomplete source graph")
        source = {p.relative_to(source_dir).as_posix(): provenance.digest(p.read_bytes())
                  for p in Path(source_dir).rglob("*.py")}
        seen, parent = reach.reachable(cg)
    executed = set(executed) if executed else None

    rows: list[dict] = []
    for item in classified:
        loaded_flag = item["status"] == "LOADED"
        for v in vulns.match_offline(item["distribution"], item["version"], feed):
            funcs = v.get("functions", [])
            reachable: bool | None = None
            evidence = None
            # Runtime observation is ground truth: if we saw the function run, it
            # is reachable, no matter what static analysis concluded.
            if executed and funcs:
                hit = next((fn for fn in funcs if fn in executed), None)
                if hit:
                    reachable, evidence = True, [f"observed executing {hit}"]
            if reachable is None and seen is not None and funcs:
                reachable = False
                for fn in funcs:
                    path = reach.path_to(fn, seen, parent)
                    if path:
                        reachable, evidence = True, path
                        break
            rows.append(
                {
                    "distribution": item["distribution"],
                    "version": item["version"],
                    "cve": v["id"],
                    "loaded": loaded_flag or bool(executed and executed.intersection(funcs)),
                    "executed": bool(executed and executed.intersection(funcs)) or None,
                    "installed": True,
                    "functions": funcs,
                    "reachable": reachable,
                    "evidence": evidence,
                    "context": context or {},
                    # Surface the risk factors so a client can show *why* the score is what it is.
                    "severity": v.get("severity", "MEDIUM"),
                    "epss": v.get("epss", 0.0),
                    "kev": v.get("kev", False),
                    "fixed_version": v.get("fixed"),
                }
            )
    # Merge multi-ecosystem components (Go/Java/.NET/Node from `runtimes`) into
    # the same risk-ranked view, correlated and enriched by vulnintel.
    if components:
        from sentinel_vulnintel import correlate

        for v in correlate.enrich(components, feed=comp_feed):
            rows.append(
                {
                    "distribution": v["name"],
                    "version": v["version"],
                    "cve": v["cve"],
                    "loaded": False,
                    "functions": [],
                    "reachable": None,
                    "evidence": None,
                    "context": context or {},
                    "ecosystem": v["ecosystem"],
                    "maturity": v.get("maturity"),
                    "severity": v["severity"],
                    "epss": v["epss"],
                    "kev": v["kev"],
                    "fixed_version": v.get("fixed"),
                }
            )
    inputs = [installed, sorted(loaded), sorted(executed or []), components, context, source]
    meta = provenance.metadata(
        artifact if artifact is not None else inputs,
        {"feed_hash": provenance.digest([feed, comp_feed]), "aliases": aliases,
         "mode": "orchestrator", "inputs_hash": provenance.digest(inputs)},
        target, acquired_at, memory)
    return provenance.finalize(rows, meta)
