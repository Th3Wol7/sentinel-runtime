"""sentinel-report: produce reports from orchestrator findings.

    sentinel-orchestrate --snapshot workload.json --source ./app --json > findings.json
    sentinel-report -i findings.json --type executive --format md
    sentinel-report -i findings.json --type technical --format pdf -o report.pdf
    sentinel-report -i findings.json --format csv -o findings.csv
    sentinel-report -i findings.json --type incident --timeline events.json --format html
"""
from __future__ import annotations

import argparse
import json
import sys

from . import build, render


def _load(path: str):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="sentinel-report", description=__doc__)
    p.add_argument("-i", "--input", required=True, help="analysis JSON or orchestrator findings list")
    p.add_argument("--type", choices=["executive", "technical", "incident"], default="executive")
    p.add_argument("--format", choices=["md", "html", "pdf", "csv"], default="md")
    p.add_argument("--timeline", help="timeline events JSON (for --type incident)")
    p.add_argument("-o", "--output", help="write to a file instead of stdout")
    args = p.parse_args(argv)

    data = _load(args.input)
    findings = data if isinstance(data, list) else data["findings"]
    inventory = data.get("inventory") if isinstance(data, dict) else None
    table = build.inventory_table(inventory, findings) if inventory else None

    if args.format == "csv":
        data: str | bytes = render.inventory_to_csv(table) if table else render.findings_to_csv(findings)
    else:
        if args.type == "incident":
            report = build.incident(findings, _load(args.timeline) if args.timeline else [])
        elif args.type == "technical":
            report = build.technical(findings)
        else:
            report = build.executive(findings)
        if table:
            report.summary.insert(0, f"Runtime components: {len(table.rows)}")
            report.tables.append(table)
        data = {"md": render.to_markdown, "html": render.to_html, "pdf": render.to_pdf}[args.format](report)

    if args.output:
        mode = "wb" if isinstance(data, bytes) else "w"
        with open(args.output, mode) as f:
            f.write(data)
    elif isinstance(data, bytes):
        sys.stdout.buffer.write(data)
    else:
        sys.stdout.write(data)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
