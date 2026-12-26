"""sentinel-assist: ask an evidence-grounded question about an incident.

    # evidence can be a case export, orchestrator findings, or any JSON list
    sentinel-control ... /v1/cases/inc1/export  > case.json
    SENTINEL_AI_PROVIDER=anthropic SENTINEL_AI_API_KEY=... \
      sentinel-assist "Why is this critical?" --evidence case.json

Providers: anthropic | openai | google | openrouter | local (OpenAI-compatible,
e.g. Ollama). Config via SENTINEL_AI_PROVIDER / _API_KEY / _MODEL / _BASE_URL.
"""
from __future__ import annotations

import argparse
import json
import sys

from . import assistant, providers


def _evidence(obj) -> list:
    # Accept a bare list, a case export, or orchestrator findings.
    if isinstance(obj, list):
        return obj
    if isinstance(obj, dict):
        return (obj.get("evidence") or []) + (obj.get("notes") or [])
    return [obj]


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
