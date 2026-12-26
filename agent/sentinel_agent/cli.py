"""sentinel-agent: recover runtime dependencies and correlate CVEs.

    sentinel-agent scan                 # scan THIS interpreter
    sentinel-agent scan --snapshot s.json   # scan a captured target process
    sentinel-agent snapshot > s.json    # capture loaded modules (run inside target)
    sentinel-agent scan --online        # use OSV.dev instead of the offline feed
    sentinel-agent scan --json          # machine-readable output
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import recover, vulns

_DEFAULT_FEED = Path(__file__).with_name("data") / "vulns.sample.json"


def _cmd_snapshot(_args) -> int:
    json.dump(recover.current_loaded_modules(), sys.stdout)
    return 0


def _cmd_scan(args) -> int:
    installed = recover.installed_distributions()
    if args.snapshot:
        loaded = json.loads(Path(args.snapshot).read_text(encoding="utf-8"))
    else:
        loaded = recover.current_loaded_modules()

    classified = recover.classify(installed, loaded)
    feed = None if args.online else vulns.load_feed(args.feed)
    report = vulns.correlate(classified, feed, online=args.online)

    if args.json:
        json.dump(report, sys.stdout, indent=2)
        print()
        return 0

    loaded_n = sum(1 for r in report if r["status"] == "LOADED")
    vuln_n = sum(1 for r in report if r["vulnerabilities"])
    print(f"Installed: {len(report)}   Loaded (runtime surface): {loaded_n}   Vulnerable: {vuln_n}\n")
    print(f"{'RISK':>5}  {'STATUS':<10} {'PACKAGE':<28} {'VERSION':<12} VULNS")
    for r in report:
        ids = ", ".join(v["id"] for v in r["vulnerabilities"]) or "-"
        print(f"{r['max_risk']:>5}  {r['status']:<10} {r['distribution']:<28} {r['version']:<12} {ids}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sentinel-agent", description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    scan = sub.add_parser("scan", help="recover deps and correlate CVEs")
    scan.add_argument("--snapshot", help="JSON file of loaded module names from a target process")
    scan.add_argument("--feed", default=str(_DEFAULT_FEED), help="offline vuln feed (JSON)")
    scan.add_argument("--online", action="store_true", help="query OSV.dev instead of the offline feed")
    scan.add_argument("--json", action="store_true", help="machine-readable output")
    scan.set_defaults(func=_cmd_scan)

    snap = sub.add_parser("snapshot", help="print this process's loaded modules as JSON")
    snap.set_defaults(func=_cmd_snapshot)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
