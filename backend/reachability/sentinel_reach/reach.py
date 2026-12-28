"""Reachability over a CallGraph: what can execution actually get to?"""
from __future__ import annotations

from collections import deque

from .callgraph import CallGraph


def reachable(cg: CallGraph, roots: set[str] | None = None) -> tuple[set[str], dict[str, str | None]]:
    """BFS from `roots`. Returns the reached names and a parent map for
    reconstructing evidence paths.

    Default roots: every module's top-level code, plus every defined function
    whose name is referenced as a value (escape analysis — handles callbacks and
    other dynamic dispatch the static graph can't follow). An explicit `roots`
    set is used verbatim."""
    if roots:
        roots = set(roots)
    else:
        roots = set(cg.module_nodes)
        roots |= {fq for fq in cg.defined if fq.rsplit(".", 1)[-1] in cg.referenced}
    seen = set(roots)
    parent: dict[str, str | None] = {r: None for r in roots}
    q = deque(sorted(roots))
    while q:
        node = q.popleft()
        for target in sorted(cg.edges.get(node, ())):
            if target not in seen:
                seen.add(target)
                parent[target] = node
                q.append(target)
    return seen, parent


def find_match(target: str, names: set[str]) -> str | None:
    """A reached name matching `target` — exact, or any symbol inside it
    (`yaml` matches `yaml.load`)."""
    prefix = target + "."
    for n in sorted(names):
        if n == target or n.startswith(prefix):
            return n
    return None


def path_to(target: str, seen: set[str], parent: dict[str, str | None]) -> list[str] | None:
    hit = find_match(target, seen)
    if hit is None:
        return None
    path = []
    node: str | None = hit
    while node is not None:
        path.append(node)
        node = parent.get(node)
    return list(reversed(path))


def external_symbols(cg: CallGraph, seen: set[str]) -> list[str]:
    """Reached calls that aren't defined in the project (library/builtin calls)."""
    return sorted(n for n in seen if n not in cg.defined and n not in cg.module_nodes)
