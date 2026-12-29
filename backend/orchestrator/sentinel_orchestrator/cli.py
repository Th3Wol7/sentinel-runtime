"""sentinel-orchestrate: full runtime supply-chain investigation.

    sentinel-orchestrate --snapshot workload.json --json
    sentinel-orchestrate --source ./app --snapshot t.json    # a captured process
    sentinel-orchestrate --source ./app --inventory versions.json --core core.1234 --core-python python3.10-dbg

--source is the app tree used for reachability. --core recovers loaded modules
by unioning the Rust memory-parser (file-backed) with pycore (in-memory CPython
sys.modules, enabled by --core-python). Either source may be absent.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

import sentinel_agent
from sentinel_agent import vulns

from . import investigate

_DEFAULT_FEED = Path(sentinel_agent.__file__).parent / "data" / "vulns.sample.json"


def _agent_json(cmd: list[str], label: str) -> list[str] | None:
    """Run a tool that prints a JSON module list; warn-and-skip on failure."""
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True)
    except FileNotFoundError:
        print(f"warning: {label} unavailable ({cmd[0]} not found) — skipping", file=sys.stderr)
        return None
    if proc.returncode != 0:
        print(f"warning: {label} failed — skipping: {(proc.stderr or proc.stdout).strip()}", file=sys.stderr)
        return None
    return json.loads(proc.stdout)


def _pycore_cli(args) -> str:
    return args.pycore or str(Path(__file__).resolve().parents[2] / "pycore" / "cli.py")


def _loaded_modules(args) -> list[str]:
    if args.snapshot:
        return json.loads(Path(args.snapshot).read_text(encoding="utf-8"))
    if args.core:
        # Union file-backed recovery (Rust) with in-memory CPython modules
        # (pycore). Either may be absent; we warn and use whatever we get.
        rust = _agent_json([args.mp_bin, "--core", args.core, "--format", "agent"], "memory-parser")
        pyc = None
        if args.core_python:
            pyc = _agent_json(
                [sys.executable, _pycore_cli(args), "--core", args.core,
                 "--python", args.core_python, "--format", "agent"],
                "pycore",
            )
        merged = investigate.merge_modules(rust, pyc)
        if not merged:
            raise SystemExit(
                "no modules recovered from core — build the memory-parser or pass --core-python for pycore"
            )
        return merged
    raise SystemExit("Provide --snapshot or --core and a target inventory")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="sentinel-orchestrate", description=__doc__)
    p.add_argument("--inventory", help="target distribution-to-version JSON map")
    p.add_argument("--source", help="app source tree for reachability analysis")
    p.add_argument("--snapshot", help="workload snapshot or target module list with --inventory")
    p.add_argument("--core", help="ELF core dump (unions memory-parser + pycore)")
    p.add_argument("--mp-bin", default="sentinel-memory-parser", help="memory-parser binary")
    p.add_argument("--core-python", help="python binary that produced the core (enables pycore)")
    p.add_argument("--pycore", help="path to pycore/cli.py (default: sibling in repo)")
    p.add_argument("--feed", default=str(_DEFAULT_FEED), help="offline vuln feed")
    p.add_argument("--executed", help="JSON list of executed functions from sentinel-trace")
    p.add_argument("--context", help="host-context JSON; default: unknown")
    p.add_argument("--no-context", action="store_true", help="ignore host context")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)

    executed = None
    if args.executed:
        executed = set(json.loads(Path(args.executed).read_text(encoding="utf-8")))

    if args.no_context:
        context = None
    elif args.context:
        context = json.loads(Path(args.context).read_text(encoding="utf-8"))
    else:
        context = None

    if bool(args.snapshot) == bool(args.core):
        p.error("Choose exactly one target artifact")
    payload = {}
    loaded = _loaded_modules(args)
    aliases = {"yaml": ["pyyaml"]}
    if isinstance(loaded, dict) and loaded.get("target") and loaded.get("inventory"):
        payload = loaded
        inventory = payload["versions"]
        if not args.context and not args.no_context:
            context = payload.get("context")
        if not args.executed:
            executed = set(payload.get("executed", []))
        loaded = payload["python_top_level"]
        for dist, names in payload.get("imports_by_distribution", {}).items():
            for name in names:
                aliases[name] = [dist]
    elif args.inventory and isinstance(loaded, list):
        inventory = json.loads(Path(args.inventory).read_text(encoding="utf-8"))
    else:
        p.error("Supply a target snapshot or add --inventory for a core or module list")
    rows = investigate.investigate(
        inventory,
        loaded,
        vulns.load_feed(args.feed),
        args.source,
        pkg_to_dist=aliases,
        artifact=Path(args.snapshot or args.core).read_bytes(),
        memory=bool(args.core),
        target=payload.get("target"),
        acquired_at=payload.get("acquired_at"),
        executed=executed,
        context=context,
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
