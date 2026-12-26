"""Static detection of dynamic behavior the call graph can't follow:

- reflection / dynamic loading (`__import__`, `importlib.import_module`, `eval`,
  `exec`, `getattr`-dispatch) — so an analyst knows where the static reachability
  picture has blind spots;
- web API endpoints (route decorators) — which are real entry points for
  reachability (`reach.reachable(cg, roots=...)`).
"""
from __future__ import annotations

import ast

_REFLECTION = {"__import__", "eval", "exec", "compile"}
_DYNAMIC_IMPORT = {"importlib.import_module", "import_module", "__import__"}
_ROUTE_METHODS = {"route", "get", "post", "put", "delete", "patch"}


def _callee(func: ast.expr) -> str:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        base = _callee(func.value)
        return f"{base}.{func.attr}" if base else func.attr
    return ""


def detect_reflection(source: str) -> list[dict]:
    out = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Call):
            continue
        name = _callee(node.func)
        tail = name.split(".")[-1]
        if name in _DYNAMIC_IMPORT or name.endswith(".import_module"):
            out.append({"kind": "dynamic_import", "name": name, "line": node.lineno})
        elif tail in _REFLECTION:
            out.append({"kind": tail, "name": name, "line": node.lineno})
        elif tail == "getattr" and len(node.args) >= 2:
            out.append({"kind": "getattr_dispatch", "name": name, "line": node.lineno})
    return out


def detect_endpoints(source: str) -> list[dict]:
    out = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for deco in node.decorator_list:
            if not isinstance(deco, ast.Call):
                continue
            method = _callee(deco.func).split(".")[-1]
            if method not in _ROUTE_METHODS:
                continue
            path = ""
            if deco.args and isinstance(deco.args[0], ast.Constant):
                path = str(deco.args[0].value)
            out.append({
                "method": "ANY" if method == "route" else method.upper(),
                "path": path,
                "function": node.name,
                "line": node.lineno,
            })
    return out
