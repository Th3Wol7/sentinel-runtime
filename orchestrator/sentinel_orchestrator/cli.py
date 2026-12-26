"""sentinel-orchestrate: full runtime supply-chain investigation.

    sentinel-orchestrate --source ./app                      # scan THIS interpreter
    sentinel-orchestrate --source ./app --snapshot t.json    # a captured process
    sentinel-orchestrate --source ./app --core core.1234     # an ELF core dump
    sentinel-orchestrate --source ./app --json

--source is the app tree used for reachability. --core shells out to the
memory-parser (`--mp-bin`, default `sentinel-memory-parser`).
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

import sentinel_agent
from sentinel_agent import recover, vulns

from . import investigate

_DEFAULT_FEED = Path(sentinel_agent.__file__).parent / "data" / "vulns.sample.json"


def _loaded_modules(args) -> list[str]:
    if args.snapshot:
        return json.loads(Path(args.snapshot).read_text(encoding="utf-8"))
    if args.core:
        out = subprocess.run(
            [args.mp_bin, "--core", args.core, "--format", "agent"],
            capture_output=True,
            text=True,
        )
        if out.returncode != 0:
            raise SystemExit(f"memory-parser failed: {out.stderr.strip()}")
        return json.loads(out.stdout)
    return recover.current_loaded_modules()


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="sentinel-orchestrate", description=__doc__)
    p.add_argument("--source", help="app source tree for reachability analysis")
    p.add_argument("--snapshot", help="JSON list of loaded modules from a target")
    p.add_argument("--core", help="ELF core dump (via memory-parser)")
    p.add_argument("--mp-bin", default="sentinel-memory-parser", help="memory-parser binary")
    p.add_argument("--feed", default=str(_DEFAULT_FEED), help="offline vuln feed")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)

    rows = investigate.investigate(
        recover.installed_distributions(),
        _loaded_modules(args),
        vulns.load_feed(args.feed),
        args.source,
    )

    if args.json:
        json.dump(rows, sys.stdout, indent=2)
        print()
        return 0

    if not rows:
        print("No vulnerabilities matched the loaded dependencies.")
        return 0
    print(f"{'RISK':>5}  {'LOADED':<6} {'REACH':<9} {'CVE':<18} PACKAGE")
    for r in rows:
        reach_s = {True: "yes", False: "no", None: "n/a"}[r["reachable"]]
        print(f"{r['risk']:>5}  {str(r['loaded']):<6} {reach_s:<9} {r['cve']:<18} {r['distribution']} {r['version']}")
        if r["evidence"]:
            print("       via " + " -> ".join(r["evidence"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
