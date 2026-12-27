"""sentinel-vulnintel: correlate components with CVEs across ecosystems and
enrich with live EPSS + CISA KEV.

    sentinel-runtimes go ./bin --format json > comps.json
    sentinel-vulnintel -i comps.json --online --epss --kev --json

`-i` is a JSON list of {name, version, ecosystem} (what `sentinel-runtimes
--format json` emits, or the agent's loaded components).
"""
from __future__ import annotations

import argparse
import json
import sys

from . import correlate, epss as epss_mod, kev as kev_mod


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="sentinel-vulnintel", description=__doc__)
    p.add_argument("-i", "--input", required=True, help="JSON list of components")
    p.add_argument("--feed", help="offline multi-ecosystem vuln feed (JSON)")
    p.add_argument("--online", action="store_true", help="query OSV.dev")
    p.add_argument("--epss", action="store_true", help="fetch live EPSS scores")
    p.add_argument("--kev", action="store_true", help="fetch the CISA KEV catalog")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)

    components = json.load(open(args.input, encoding="utf-8"))
    feed = json.load(open(args.feed, encoding="utf-8")) if args.feed else None

    # First pass to discover which CVEs matched, then enrich.
    rows = correlate.enrich(components, feed=feed, online=args.online)
    cves = correlate.all_cves(rows)
    epss_map = epss_mod.fetch(cves) if (args.epss and cves) else None
    kev_set = kev_mod.fetch() if args.kev else None
    if epss_map or kev_set:
        rows = correlate.enrich(components, feed=feed, online=args.online, epss=epss_map, kev=kev_set)

    if args.json:
        json.dump(rows, sys.stdout, indent=2)
        print()
    else:
        print(f"{len(rows)} vulnerabilities across {len(components)} components:")
        for r in rows:
            flag = " [KEV]" if r["kev"] else ""
            print(f"  {r['name']}@{r['version']} ({r['ecosystem']})  {r['cve']}  {r['severity']}  EPSS {r['epss']}{flag}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
