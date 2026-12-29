"""sentinel-ingest: push pipeline outputs into a case as searchable evidence.

    sentinel-orchestrate --snapshot workload.json --source ./app --json > findings.json
    sentinel-ingest --server http://host:8787 --token "$ADMIN" --case inc1 \
      --findings findings.json --events events.json --components comps.json
"""
from __future__ import annotations

import argparse
import json
import urllib.request

from . import ingest


def _load(path: str):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="sentinel-ingest", description=__doc__)
    p.add_argument("--server", required=True)
    p.add_argument("--token", required=True, help="admin token or session token")
    p.add_argument("--case", default="default")
    p.add_argument("--findings")
    p.add_argument("--events")
    p.add_argument("--components")
    args = p.parse_args(argv)

    items: list[dict] = []
    if args.findings:
        findings = _load(args.findings)
        if isinstance(findings, dict):
            findings = findings.get("findings")
        if not isinstance(findings, list) or not all(isinstance(f, dict) and isinstance(f.get("cve"), str)
                                                      for f in findings):
            p.error("Expected a findings array or a report containing findings")
        items += ingest.from_findings(findings)
    if args.events:
        items += ingest.from_events(_load(args.events))
    if args.components:
        items += ingest.from_components(_load(args.components))
    if not items:
        raise SystemExit("nothing to ingest — pass --findings/--events/--components")

    body = json.dumps({"case": args.case, "items": items}).encode()
    req = urllib.request.Request(
        args.server.rstrip("/") + "/v1/evidence/batch",
        data=body,
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {args.token}"},
    )
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 (operator URL)
        print(f"ingested {json.load(resp)['ingested']} evidence items into case {args.case}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
