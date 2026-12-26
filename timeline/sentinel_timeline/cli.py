"""sentinel-timeline: reconstruct an incident timeline.

    sentinel-timeline snapshot > s1.json      # capture process state (Linux)
    sentinel-timeline diff s1.json s2.json     # host events between two snapshots
    sentinel-timeline audit audit.json         # control-plane events (/v1/audit output)
    sentinel-timeline build s1.json s2.json --audit audit.json --json
"""
from __future__ import annotations

import argparse
import json
import sys
import time

from . import audit, procdiff
from .events import Event, order


def _load(path: str):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _print(events: list[Event], as_json: bool) -> None:
    events = order(events)
    if as_json:
        json.dump([e.as_dict() for e in events], sys.stdout, indent=2)
        print()
        return
    for e in events:
        when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e.ts))
        print(f"{when}  {e.kind:<21} {e.host:<16} {e.subject:<26} {e.detail}")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="sentinel-timeline", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("snapshot", help="capture current process state as JSON (Linux)")

    d = sub.add_parser("diff", help="host events between two snapshots")
    d.add_argument("old")
    d.add_argument("new")
    d.add_argument("--json", action="store_true")

    a = sub.add_parser("audit", help="events from a control-plane audit log")
    a.add_argument("audit_file")
    a.add_argument("--json", action="store_true")

    b = sub.add_parser("build", help="merged host + control-plane timeline")
    b.add_argument("old")
    b.add_argument("new")
    b.add_argument("--audit")
    b.add_argument("--json", action="store_true")

    args = p.parse_args(argv)

    if args.cmd == "snapshot":
        from . import collect  # imported lazily: Linux-only

        json.dump(collect.snapshot(), sys.stdout)
        print()
        return 0
    if args.cmd == "diff":
        _print(procdiff.diff(_load(args.old), _load(args.new)), args.json)
        return 0
    if args.cmd == "audit":
        _print(audit.from_audit(_load(args.audit_file)), args.json)
        return 0
    if args.cmd == "build":
        events = procdiff.diff(_load(args.old), _load(args.new))
        if args.audit:
            events += audit.from_audit(_load(args.audit))
        _print(events, args.json)
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
