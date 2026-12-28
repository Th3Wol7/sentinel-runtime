"""Build a static call graph from a Python project's source.

Reachability's core question is "is the vulnerable function actually called?".
A library can be loaded yet its vulnerable function never reached — that's the
false positive runtime analysis is meant to kill. We answer it first-order with
the stdlib `ast`: resolve imports, map each function to the call targets in its
body, and let `reach.py` walk from entrypoints to a target symbol.

Deliberately conservative and simple. Dynamic dispatch (`getattr`, instance
method calls), `import *`, and name reassignment are not resolved — documented
limits, not bugs. Over-approximating roots (every module's top-level code) keeps
us from *wrongly* calling something unreachable.
"""
from __future__ import annotations

import ast
from pathlib import Path

MODULE_NODE = "<module>"  # edge source for a module's top-level code


class CallGraph:
    def __init__(self) -> None:
        self.edges: dict[str, set[str]] = {}  # caller fqname -> callee targets
        self.defined: set[str] = set()  # fqnames of functions defined in the tree
        self.module_nodes: set[str] = set()  # "<mod>:<module>" roots
        self.referenced: set[str] = set()  # simple names used as a value (callbacks)

    def add_edge(self, src: str, dst: str) -> None:
        self.edges.setdefault(src, set()).add(dst)


def module_name(root: Path, file: Path) -> str:
    parts = list(file.relative_to(root).with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def build(root: str | Path) -> CallGraph:
    root = Path(root)
    cg = CallGraph()
    cg.skipped = []
    parsed: list[tuple[str, ast.Module]] = []
    for file in sorted(root.rglob("*.py")):
        try:
            tree = ast.parse(file.read_text(encoding="utf-8"))
        except (SyntaxError, UnicodeDecodeError):
            cg.skipped.append(str(file.relative_to(root)))
            continue  # skip unparseable files rather than abort the whole scan
        mod = module_name(root, file)
        parsed.append((mod, tree))
        cg.defined.update(_defined_functions(mod, tree))
    for mod, tree in parsed:
        _Collector(mod, cg).visit(tree)
    return cg


def _defined_functions(mod: str, tree: ast.Module) -> list[str]:
    out: list[str] = []

    def walk(node: ast.AST, prefix: str) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fq = f"{prefix}.{child.name}"
                out.append(fq)
                walk(child, fq)
            elif isinstance(child, ast.ClassDef):
                walk(child, f"{prefix}.{child.name}")
            else:
                walk(child, prefix)

    walk(tree, mod)
    return out


class _Collector(ast.NodeVisitor):
    def __init__(self, mod: str, cg: CallGraph) -> None:
        self.mod = mod
        self.cg = cg
        self.imports: dict[str, str] = {}  # local name -> fully-qualified target
        self.name_prefix = [mod]  # for building def qualnames (tracks classes)
        self.scope = [f"{mod}:{MODULE_NODE}"]  # edge source for calls
        cg.module_nodes.add(self.scope[0])
        cg.edges.setdefault(self.scope[0], set())

    def visit_Import(self, node: ast.Import) -> None:
        for a in node.names:
            if a.asname:
                self.imports[a.asname] = a.name
            else:
                top = a.name.split(".")[0]
                self.imports[top] = top  # keep `a.b.c` attribute chain intact

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        base = node.module or ""
        for a in node.names:
            local = a.asname or a.name
            self.imports[local] = f"{base}.{a.name}" if base else a.name

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self.name_prefix.append(node.name)
        self.generic_visit(node)
        self.name_prefix.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        fq = ".".join(self.name_prefix + [node.name])
        self.cg.edges.setdefault(fq, set())
        self.name_prefix.append(node.name)
        self.scope.append(fq)
        self.generic_visit(node)
        self.scope.pop()
        self.name_prefix.pop()

    visit_AsyncFunctionDef = visit_FunctionDef  # type: ignore[assignment]

    def visit_Call(self, node: ast.Call) -> None:
        target = self._resolve(node.func)
        if target:
            self.cg.add_edge(self.scope[-1], target)
        # Visit args/keywords but NOT node.func, so the callee's own name is not
        # counted as a value-reference (only genuine callbacks are).
        for arg in [*node.args, *(kw.value for kw in node.keywords)]:
            self.visit(arg)

    def visit_Name(self, node: ast.Name) -> None:
        # A name loaded as a value (not in call position) may be invoked later
        # via a callback/registry/decorator — escape analysis treats it so.
        if isinstance(node.ctx, ast.Load):
            self.cg.referenced.add(node.id)

    def _dotted(self, expr: ast.expr) -> str | None:
        if isinstance(expr, ast.Name):
            return expr.id
        if isinstance(expr, ast.Attribute):
            base = self._dotted(expr.value)
            return f"{base}.{expr.attr}" if base else None
        return None

    def _resolve(self, expr: ast.expr) -> str | None:
        dotted = self._dotted(expr)
        if not dotted:
            return None  # dynamic call we can't resolve statically
        head, _, rest = dotted.partition(".")
        if head in self.imports:
            mapped = self.imports[head]
            return f"{mapped}.{rest}" if rest else mapped
        local_fq = f"{self.mod}.{dotted}"
        if local_fq in self.cg.defined:
            return local_fq  # call to a function defined in this project
        return dotted  # unresolved; kept as an opaque leaf
