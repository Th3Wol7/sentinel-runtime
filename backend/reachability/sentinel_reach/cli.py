"""sentinel-reach: is a vulnerable function actually reachable in this project?

    sentinel-reach ./app --target yaml.load --target pickle.loads
    sentinel-reach ./app                      # list all reachable library calls
    sentinel-reach ./app --entry app.main.run # restrict roots to one entrypoint
    sentinel-reach ./app --target yaml.load --json

Point it at your app; add your venv's site-packages too if the vulnerable
function is only reached through a third-party library.
"""
from __future__ import annotations

import argparse
import json
import sys

from . import callgraph, reach


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="sentinel-reach", description=__doc__)
    p.add_argument("project", help="path to the Python source tree")
    p.add_argument("--target", action="append", default=[], help="vulnerable symbol, e.g. yaml.load (repeatable)")
    p.add_argument("--entry", action="append", default=[], help="restrict roots to these fqnames (repeatable)")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)

    cg = callgraph.build(args.project)
    seen, parent = reach.reachable(cg, set(args.entry) or None)

    if not args.target:
        symbols = reach.external_symbols(cg, seen)
        if args.json:
            json.dump(symbols, sys.stdout, indent=2)
            print()
        else:
            print(f"{len(symbols)} reachable library/builtin calls:")
            for s in symbols:
                print(f"  {s}")
        return 0

    results = []
    for t in args.target:
        path = reach.path_to(t, seen, parent)
        results.append({"target": t, "reachable": path is not None, "via": path})

    if args.json:
        json.dump(results, sys.stdout, indent=2)
        print()
    else:
        for r in results:
            print(f"{'REACHABLE' if r['reachable'] else 'not reachable'}: {r['target']}")
            if r["via"]:
                print("  via " + " -> ".join(r["via"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
