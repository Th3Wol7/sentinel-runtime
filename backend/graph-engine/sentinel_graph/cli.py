"""sentinel-graph: turn orchestrator findings into an attack graph.

    sentinel-orchestrate --snapshot workload.json --source ./app --json | sentinel-graph --format cypher
    sentinel-graph --input findings.json --format json
    sentinel-graph --input findings.json --format cypher | cypher-shell

`--format cypher` output imports straight into Neo4j; `--format json` feeds the
dashboard.
"""
from __future__ import annotations

import argparse
import json
import sys

from . import build, export


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="sentinel-graph", description=__doc__)
    p.add_argument("--input", help="orchestrator --json output (default: stdin)")
    p.add_argument("--app", default="application", help="application node name")
    p.add_argument("--format", choices=["json", "cypher"], default="json")
    args = p.parse_args(argv)

    raw = open(args.input, encoding="utf-8").read() if args.input else sys.stdin.read()
    rows = json.loads(raw)
    graph = build.build_graph(rows, app=args.app)

    out = export.to_json(graph) if args.format == "json" else export.to_cypher(graph)
    print(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
