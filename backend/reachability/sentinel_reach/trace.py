"""Runtime execution tracer — observe which functions actually ran.

Static reachability guesses; this records ground truth via `sys.setprofile`,
capturing both Python and C-level calls. A vulnerable function seen here was
definitely reached, resolving the dynamic-dispatch cases static analysis can't.

Names use `module.qualname` (e.g. `yaml.load`, `builtins.eval`), matching the
reachability target syntax, so the executed set drops straight into
`reach.find_match`.
"""
from __future__ import annotations

import argparse
import json
import runpy
import sys

from . import reach


def _qual(code) -> str:
    return getattr(code, "co_qualname", code.co_name)  # co_qualname is 3.11+


def run_callable(func) -> set[str]:
    """Run `func` under the profiler, returning the set of executed functions."""
    executed: set[str] = set()

    def profiler(frame, event, arg):
        if event == "call":
            mod = frame.f_globals.get("__name__", "")
            if mod:
                executed.add(f"{mod}.{_qual(frame.f_code)}")
        elif event == "c_call":  # C builtins/extensions the static graph never sees
            mod = getattr(arg, "__module__", None)
            qn = getattr(arg, "__qualname__", getattr(arg, "__name__", None))
            if mod and qn:
                executed.add(f"{mod}.{qn}")

    old = sys.getprofile()
    sys.setprofile(profiler)
    try:
        func()
    finally:
        sys.setprofile(old)
    return executed


def _stack(frame) -> list[str]:
    out = []
    f = frame
    while f is not None:
        mod = f.f_globals.get("__name__", "")
        out.append(f"{mod}.{_qual(f.f_code)}")
        f = f.f_back
    return out


def run_with_stacks(func) -> tuple[set[str], dict[str, list[str]]]:
    """Like run_callable, but also reconstruct the call stack at the first time
    each function was entered — the stack trace that reached it."""
    executed: set[str] = set()
    stacks: dict[str, list[str]] = {}

    def profiler(frame, event, arg):
        if event == "call":
            mod = frame.f_globals.get("__name__", "")
            if mod:
                name = f"{mod}.{_qual(frame.f_code)}"
                executed.add(name)
                if name not in stacks:
                    stacks[name] = _stack(frame)

    old = sys.getprofile()
    sys.setprofile(profiler)
    try:
        func()
    finally:
        sys.setprofile(old)
    return executed, stacks


def run_script(path: str, argv: list[str] | None = None) -> set[str]:
    saved = sys.argv
    sys.argv = [path, *(argv or [])]
    try:
        return run_callable(lambda: runpy.run_path(path, run_name="__main__"))
    finally:
        sys.argv = saved


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="sentinel-trace",
        description="Run a script and record which functions actually executed.",
    )
    p.add_argument("script")
    p.add_argument("--target", action="append", default=[], help="symbol to check, e.g. yaml.load")
    p.add_argument("--json", action="store_true")
    p.add_argument("args", nargs="*", help="arguments passed to the script")
    ns = p.parse_args(argv)

    executed = run_script(ns.script, ns.args)

    if ns.target:
        results = [{"target": t, "executed": reach.find_match(t, executed) is not None} for t in ns.target]
        if ns.json:
            json.dump(results, sys.stdout, indent=2)
            print()
        else:
            for r in results:
                print(f"{'EXECUTED' if r['executed'] else 'not executed'}: {r['target']}")
        return 0

    if ns.json:
        json.dump(sorted(executed), sys.stdout, indent=2)
        print()
    else:
        print(f"{len(executed)} functions executed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
