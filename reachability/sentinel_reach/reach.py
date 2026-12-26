"""Reachability over a CallGraph: what can execution actually get to?"""
from __future__ import annotations

from collections import deque

from .callgraph import CallGraph


def reachable(cg: CallGraph, roots: set[str] | None = None) -> tuple[set[str], dict[str, str | None]]:
    """BFS from `roots` (default: every module's top-level code). Returns the
    reached names and a parent map for reconstructing evidence paths."""
    roots = roots if roots else set(cg.module_nodes)
    seen = set(roots)
    parent: dict[str, str | None] = {r: None for r in roots}
    q = deque(roots)
    while q:
        node = q.popleft()
        for target in cg.edges.get(node, ()):
            if target not in seen:
                seen.add(target)
                parent[target] = node
                q.append(target)
    return seen, parent


def find_match(target: str, names: set[str]) -> str | None:
    """A reached name matching `target` — exact, or any symbol inside it
    (`yaml` matches `yaml.load`)."""
    prefix = target + "."
    for n in names:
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
