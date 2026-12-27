"""sentinel-pycore: recover loaded Python modules from a CPython core dump.

Runs gdb against the core and prints the module list the interpreter actually
had in `sys.modules` — including in-memory-only modules that leave no file-backed
mapping for the Rust memory-parser to find.

    python3 cli.py --core /tmp/core.123 --python /usr/bin/python3.10-dbg
    python3 cli.py --core /tmp/core.123 --format agent     # JSON list for the pipeline
    python3 cli.py --core /tmp/core.123 --validate /tmp/truth.json

Linux + gdb + python3-dbg only. The core must come from a Python built with the
debug symbols gdb can find (e.g. the python3-dbg interpreter).
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))


def extract(core: str, python_bin: str = "python3", gdb_bin: str = "gdb") -> list[str]:
    cmd = [
        gdb_bin, "-batch", "-nx", "-q", python_bin, core,
        "-ex", "source " + os.path.join(_HERE, "gdb_extract.py"),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    for line in proc.stdout.splitlines():
        if line.startswith("SENTINEL_MODULES="):
            return json.loads(line[len("SENTINEL_MODULES="):])
        if line.startswith("SENTINEL_ERROR="):
            raise SystemExit("pycore extraction failed: " + line[len("SENTINEL_ERROR="):])
    raise SystemExit("pycore: no result from gdb\n--- stdout ---\n" + proc.stdout + "\n--- stderr ---\n" + proc.stderr)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="sentinel-pycore", description=__doc__)
    p.add_argument("--core", required=True)
    p.add_argument("--python", default="python3", help="python binary that produced the core")
    p.add_argument("--gdb", default="gdb")
    p.add_argument("--format", choices=["human", "agent"], default="human")
    p.add_argument("--validate", help="JSON list of expected top-level names (ground truth)")
    args = p.parse_args(argv)

    modules = extract(args.core, args.python, args.gdb)

    if args.validate:
        truth = set(json.loads(open(args.validate, encoding="utf-8").read()))
        got = set(modules)
        missing, extra = sorted(truth - got), sorted(got - truth)
        print(f"recovered {len(got)} / truth {len(truth)}  missing={len(missing)} extra={len(extra)}")
        if missing:
            print("  MISSING: " + ", ".join(missing))
        if extra:
            print("  extra:   " + ", ".join(extra))
        return 1 if missing else 0

    if args.format == "agent":
        json.dump(modules, sys.stdout)
        print()
    else:
        print(f"{len(modules)} loaded modules:")
        for m in modules:
            print(f"  {m}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
