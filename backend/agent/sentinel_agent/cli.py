"""sentinel-agent: recover runtime dependencies and correlate CVEs.

    Use sentinel_agent.capture.snapshot() inside the target for versioned scans.
    sentinel-agent scan --snapshot s.json   # scan a captured target process
    sentinel-agent snapshot > s.json    # capture loaded modules (run inside target)
    sentinel-agent snapshot --out s.json.gz # capture, gzip-compressed
    sentinel-agent scan --online        # use OSV.dev instead of the offline feed
    sentinel-agent scan --json          # machine-readable output
"""
from __future__ import annotations

import argparse
import gzip
import json
import sys
from pathlib import Path

from . import containers, recover, vulns

_DEFAULT_FEED = Path(__file__).with_name("data") / "vulns.sample.json"


def read_snapshot(path: str) -> list | dict:
    """Load a snapshot, transparently decompressing gzip (magic 1f 8b)."""
    data = Path(path).read_bytes()
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    return json.loads(data.decode("utf-8"))


def _cmd_snapshot(args) -> int:
    payload = json.dumps(recover.current_loaded_modules()).encode("utf-8")
    if args.out:
        # gzip when the target name says so — compressed snapshots travel/store cheaper.
        Path(args.out).write_bytes(gzip.compress(payload) if args.out.endswith(".gz") else payload)
    else:
        sys.stdout.buffer.write(payload)
    return 0


def _cmd_resolve(args) -> int:
    try:
        print(containers.resolve(args.ref, method=args.method))
        return 0
    except (LookupError, ValueError) as exc:
        print(exc, file=sys.stderr)
        return 1


def _cmd_scan(args) -> int:
    data = read_snapshot(args.snapshot)
    if not isinstance(data, dict) or not data.get("target") or not data.get("inventory"):
        raise SystemExit("Supply a workload snapshot with its own inventory")
    aliases = {}
    for dist, imports in data["imports_by_distribution"].items():
        for name in imports:
            aliases.setdefault(name, []).append(dist)
    classified = recover.classify(data["versions"], data["python_top_level"], aliases)
    if "module_files" in data:
        loaded = set(data["python_top_level"])
        for item in classified:
            names = data["imports_by_distribution"].get(item["distribution"], [])
            item["status"] = "LOADED" if loaded.intersection(names) else "NOT_LOADED"
            item["import_names"] = names
    feed = None if args.online else vulns.load_feed(args.feed)
    report = vulns.correlate(classified, feed, online=args.online)
    from . import evidence
    raw = Path(args.snapshot).read_bytes()
    meta = evidence.metadata(raw, {"online": args.online, "feed_hash": evidence.digest(feed or report)},
                             data["target"], data.get("acquired_at"))
    executed = set(data.get("executed", []))
    for item in report:
        for v in item["vulnerabilities"]:
            hit = next((name for name in sorted(v.get("functions", [])) if name in executed
                        and name.split(".")[0] in item["import_names"]), None)
            v.update(reachable=True if hit else None, evidence=[hit] if hit else None,
                     executed=True if hit else None, context=data.get("context", {}),
                     distribution=item["distribution"], version=item["version"], cve=v["id"],
                     installed=True, loaded=item["status"] == "LOADED", severity=v.get("severity", "MEDIUM"))
            evidence.finalize([v], meta)
        item["max_risk"] = max((v["risk"] for v in item["vulnerabilities"]), default=0)
    report.sort(key=lambda item: (-item["max_risk"], item["distribution"]))

    if args.json:
        json.dump(report, sys.stdout, indent=2)
        print()
        return 0

    loaded_n = sum(1 for r in report if r["status"] == "LOADED")
    vuln_n = sum(1 for r in report if r["vulnerabilities"])
    print(f"Installed: {len(report)}   Loaded (runtime surface): {loaded_n}   Vulnerable: {vuln_n}\n")
    print(f"{'RISK':>5}  {'STATUS':<10} {'PACKAGE':<28} {'VERSION':<12} VULNS")
    for r in report:
        ids = ", ".join(v["id"] for v in r["vulnerabilities"]) or "No match"
        if r.get("unchecked_reason"):
            ids = "Unchecked / " + r["unchecked_reason"]
        print(f"{r['max_risk']:>5}  {r['status']:<10} {r['distribution']:<28} {r['version']:<12} {ids}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sentinel-agent", description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    scan = sub.add_parser("scan", help="recover deps and correlate CVEs")
    scan.add_argument("--snapshot", required=True, help="JSON file of loaded module names from a target process")
    scan.add_argument("--feed", default=str(_DEFAULT_FEED), help="offline vuln feed (JSON)")
    scan.add_argument("--online", action="store_true", help="query OSV.dev instead of the offline feed")
    scan.add_argument("--json", action="store_true", help="machine-readable output")
    scan.set_defaults(func=_cmd_scan)

    snap = sub.add_parser("snapshot", help="print this process's loaded modules as JSON")
    snap.add_argument("--out", help="write to FILE instead of stdout (gzip-compressed if it ends in .gz)")
    snap.set_defaults(func=_cmd_snapshot)

    res = sub.add_parser("resolve", help="resolve a container/pod to a host PID for /proc acquisition")
    res.add_argument("ref", help="container id/name, or pod sandbox id")
    res.add_argument("--method", default="auto", choices=["auto", *containers.METHODS],
                     help="resolution method (default: auto — try each)")
    res.set_defaults(func=_cmd_resolve)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
