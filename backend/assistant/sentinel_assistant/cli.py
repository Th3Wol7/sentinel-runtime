"""Ask about a case export, runtime report or findings array with sentinel-assist."""
from __future__ import annotations

import argparse
import json
import sys

from . import assistant, providers


def _evidence(obj) -> list:
    if isinstance(obj, dict):
        obj = obj.get("findings", obj.get("evidence"))
    if not isinstance(obj, list):
        raise ValueError("Expected a case, report or findings array")
    return [{"kind": "cve", "key": row["cve"], "data": row}
            if isinstance(row, dict) and "cve" in row else row for row in obj]


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="sentinel-assist", description=__doc__)
    p.add_argument("question")
    p.add_argument("--evidence", required=True, help="JSON evidence (case export, findings, or a list)")
    p.add_argument("--top", type=int, default=6)
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)

    evidence = _evidence(json.load(open(args.evidence, encoding="utf-8")))
    cfg = providers.config_from_env()
    if not cfg.get("api_key") and cfg["provider"] != "local":
        raise SystemExit("set SENTINEL_AI_API_KEY (and SENTINEL_AI_PROVIDER)")

    result = assistant.answer(args.question, evidence, cfg, top=args.top)
    if args.json:
        json.dump(result, sys.stdout, indent=2)
        print()
    else:
        print(result["answer"])
        print(f"\n(grounded in {len(result['evidence'])} evidence items, {len(result['cited'])} cited)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
