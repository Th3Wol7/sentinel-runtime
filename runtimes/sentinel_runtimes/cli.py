"""sentinel-runtimes: recover dependencies from non-Python runtimes.

    sentinel-runtimes go   ./app-binary
    sentinel-runtimes java --cmdline /proc/1234/cmdline [--maps maps.txt]
    sentinel-runtimes dotnet ./App.deps.json
    sentinel-runtimes node  ./package-lock.json
    ... --json | --format agent
"""
from __future__ import annotations

import argparse
import json
import sys

from . import dotnet, golang, java, node


def _emit(components: list[dict], fmt: str) -> None:
    if fmt == "agent":
        json.dump(sorted({c["name"] for c in components}), sys.stdout)
        print()
    elif fmt == "json":
        json.dump(components, sys.stdout, indent=2)
        print()
    else:
        print(f"{len(components)} dependencies:")
        for c in components:
            print(f"  {c['name']}@{c.get('version') or '?'}  ({c['ecosystem']})")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="sentinel-runtimes", description=__doc__)
    p.add_argument("--format", choices=["human", "json", "agent"], default="human")
    sub = p.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("go", help="recover Go modules from a binary")
    g.add_argument("binary")
    j = sub.add_parser("java", help="recover JARs from a JVM process")
    j.add_argument("--cmdline", help="file with the process command line (NUL- or space-separated)")
    j.add_argument("--maps", help="file with mapped paths, one per line")
    dn = sub.add_parser("dotnet", help="recover assemblies from a .deps.json")
    dn.add_argument("deps_json")
    nd = sub.add_parser("node", help="recover modules from a package-lock.json")
    nd.add_argument("lockfile")

    args = p.parse_args(argv)

    if args.cmd == "go":
        with open(args.binary, "rb") as f:
            comps = golang.components(golang.read_binary(f.read()))
    elif args.cmd == "java":
        cmd = []
        if args.cmdline:
            raw = open(args.cmdline, "rb").read()
            cmd = raw.replace(b"\x00", b" ").decode("utf-8", "replace").split()
        maps = open(args.maps, encoding="utf-8").read().splitlines() if args.maps else []
        comps = java.recover(cmd, maps)
    elif args.cmd == "dotnet":
        comps = dotnet.components(json.load(open(args.deps_json, encoding="utf-8")))
    elif args.cmd == "node":
        comps = node.parse_package_lock(json.load(open(args.lockfile, encoding="utf-8")))
    else:
        return 1

    _emit(comps, args.format)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
