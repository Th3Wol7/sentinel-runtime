"""Recover Go module dependencies from a compiled binary.

Go links statically and embeds its full module list (what `go version -m`
prints) in the binary. We carve that build-info block out of the file — no Go
toolchain needed. This is the authoritative dependency set: Go has no dynamic
module loading.
"""
from __future__ import annotations

import re

# Contiguous run of build-info lines (go/path/mod/dep/build, tab-separated).
_BLOCK = re.compile(r"(?:(?:go|path|mod|dep|build|=>)\t[^\n\x00]*\n?)+")


def parse_modules(text: str) -> dict:
    go_version = None
    main = None
    deps: list[dict] = []
    for line in text.splitlines():
        f = line.split("\t")
        if f[0] == "go" and len(f) >= 2:
            go_version = f[1]
        elif f[0] == "mod" and len(f) >= 3:
            main = {"module": f[1], "version": f[2]}
        elif f[0] == "dep" and len(f) >= 3:
            deps.append({"module": f[1], "version": f[2]})
        elif f[0] == "=>" and len(f) >= 3 and deps:
            deps[-1] = {"module": f[1], "version": f[2], "replaced": True}
    return {"go": go_version, "main": main, "deps": deps}


def read_binary(data: bytes) -> dict:
    """Carve the largest build-info block out of raw binary bytes."""
    text = data.decode("latin-1", "replace")
    blocks = [m.group(0) for m in _BLOCK.finditer(text)]
    return parse_modules(max(blocks, key=len)) if blocks else {"go": None, "main": None, "deps": []}


def components(info: dict) -> list[dict]:
    return [{"name": d["module"], "version": d["version"], "ecosystem": "Go"} for d in info.get("deps", [])]
