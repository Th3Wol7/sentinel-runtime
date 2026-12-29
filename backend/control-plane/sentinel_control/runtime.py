"""Capture a local Python, Node.js, Ruby or PHP script or analyze an existing snapshot and verify the results."""
import argparse
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from sentinel_agent import capture
from . import analyze, replay, sbom


def describe(report):
    dist = [c for c in report["inventory"] if c["kind"] == "distribution"]
    print(f"{len(dist)} distributions | {len(report['findings'])} advisory matches | {report['metadata']['feed_scope']}")
    coverage = (report.get("recovered") or {}).get("execution_coverage")
    if isinstance(coverage, dict):
        print("Execution scope", coverage.get("scope"), "| threads", coverage.get("threads_observed", 0))
    print("Advisory coverage", report["metadata"]["advisory_coverage"])
    for c in dist:
        state = [k for k in ("loaded", "executed") if c[k]]
        if c["dynamic_imports"]:
            state.append("dynamic " + ", ".join(c["dynamic_imports"]))
        if not state:
            state.append("installed, no activity observed" if c["installed"] else "activity unknown")
        print(f"  {c['name']} {c['version'] or '?'}  {' / '.join(state)}  {c['correlation']}", c.get("unchecked_reason", ""))
    if report["comparison"]:
        print("Build SHA-256", report["comparison"]["build_hash"])
        for row in report["comparison"]["components"]:
            if row["status"] != "matched":
                print(f"  {row['status']} {row['name']}  build {row['build_versions']}  runtime {row['runtime_version']}")
    for f in report["findings"]:
        print(f"{f['priority']} | {f['distribution']} {f['version']} | {f['cve']} | {f['risk']}/100")
        if report["metadata"]["configuration"]["online"]:
            epss = "unknown" if f["epss"] is None else f"{f['epss']:.2%}"
            kev = {True: "listed", False: "not listed", None: "unknown"}[f["kev"]]
            print(f"  EPSS {epss} | KEV {kev}")
        print(" ", f["priority_reason"], *f["observed_calls"], "|", f["finding_id"])
    print("Missing activity or advisory matches do not establish safety.")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="sentinel", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("run", "analyze"):
        cmd = commands.add_parser(name)
        cmd.add_argument("--out", type=Path, default=Path("sentinel-run"))
        cmd.add_argument("--build", type=Path, help="CycloneDX or SPDX 2.3 JSON from the Python build")
        feeds = cmd.add_mutually_exclusive_group()
        feeds.add_argument("--feed", type=Path, help="local rules or synchronized OSV snapshot")
        feeds.add_argument("--online", action="store_true", help="send package names and versions to OSV and CVE IDs to FIRST, check CISA KEV")
        if name == "run":
            interpreter = cmd.add_mutually_exclusive_group()
            interpreter.add_argument("--python", default="python", help="workload interpreter")
            interpreter.add_argument("--node", action="store_true", help="capture Node.js CommonJS cache at exit")
            interpreter.add_argument("--esm", action="store_true", help="capture ES modules and CommonJS on Node 22.15+")
            interpreter.add_argument("--ruby", action="store_true", help="capture RubyGems owning loaded features")
            interpreter.add_argument("--php", action="store_true", help="capture Composer packages with included files")
            cmd.add_argument("script", type=Path)
            cmd.add_argument("args", nargs=argparse.REMAINDER)
        else:
            cmd.add_argument("snapshot", type=Path)
    verify = commands.add_parser("verify")
    verify.add_argument("directory", type=Path)
    verify.add_argument("--max-age", type=int, metavar="SECONDS", help="reject stale or future captures")
    args = parser.parse_args(argv)
    try:
        if args.command == "verify":
            root = args.directory
            report = json.loads((root / "report.json").read_bytes())
            online = report["metadata"]["configuration"]["online"]
            if (root / "feed.json").exists() == online:
                parser.error("Missing or unexpected offline feed")
            sha = replay.verify(report, (root / "capture.json").read_bytes(),
                                feed=json.loads((root / "feed.json").read_bytes()) if (root / "feed.json").exists() else None,
                                build=(root / "build.cdx.json").read_bytes() if (root / "build.cdx.json").exists() else None,
                                allow_partial=True)
            if sbom.export(report).encode() != (root / "runtime.cdx.json").read_bytes():
                raise ValueError("CycloneDX differs from replay")
            meta = report["metadata"]
            if args.max_age is not None:
                acquired = datetime.fromisoformat(meta["timestamp"].replace("Z", "+00:00"))
                age = (datetime.now(timezone.utc) - acquired).total_seconds()
                if not 0 <= age <= args.max_age:
                    parser.error("Capture outside the permitted age window")
            print("Replay matched", sha, "| captured", meta["timestamp"], "| advisory coverage", meta["advisory_coverage"])
            return 0
        out = args.out.absolute()
        if out.exists():
            parser.error("Choose a new output directory")
        build = args.build.read_bytes() if args.build else None
        feed = json.loads(args.feed.read_bytes()) if args.feed else analyze.default_feed()
        if not isinstance(feed, dict) or not isinstance(feed.get("PyPI"), dict):
            parser.error("Expected PyPI rules")
        if args.command == "run":
            with tempfile.TemporaryDirectory() as folder:
                dest = Path(folder) / "capture.json"
                env = {k: v for k, v in os.environ.items() if k.upper() not in {"PYTHONPATH", "PYTHONHOME"}}
                if args.node or args.esm or args.ruby or args.php:
                    if args.online or args.build:
                        parser.error("Use a synchronized feed for runtime packages")
                    env["SENTINEL_CAPTURE_PATH"] = str(dest)
                    if args.ruby:
                        command = ["ruby", "-r", str(Path(__file__).with_name("gems.rb"))]
                    elif args.php:
                        command = ["php", "-d", "auto_prepend_file=" + str(Path(__file__).with_name("composer.php"))]
                    else:
                        env["SENTINEL_NODE_ESM"] = "1" if args.esm else "0"
                        command = ["node", "--require", str(Path(__file__).with_name("commonjs.cjs"))]
                else:
                    command = [args.python, capture.__file__, str(dest)]
                proc = subprocess.run([*command, str(args.script.absolute()), *args.args], env=env)
                if proc.returncode:
                    return proc.returncode
                raw = dest.read_bytes()
        else:
            raw = args.snapshot.read_bytes()
        report = analyze.analyze_bytes(raw, feed, online=args.online, build=build)
        if report["mode"] != "recovered" or not report["metadata"]["target"]["pid"] or not report["metadata"]["timestamp"]:
            parser.error("Expected a target snapshot with process identity and acquisition time")
        bom = sbom.export(report)
        out.mkdir(mode=0o700, parents=True)
        (out / "capture.json").write_bytes(raw)
        if build is not None:
            (out / "build.cdx.json").write_bytes(build)
        if not args.online:
            (out / "feed.json").write_bytes(json.dumps(feed, sort_keys=True).encode())
        (out / "report.json").write_bytes(json.dumps(report, indent=2, sort_keys=True).encode())
        (out / "runtime.cdx.json").write_bytes(bom.encode())
        describe(report)
        print("Results", out)
        return 0
    except (ValueError, KeyError, TypeError, OSError, RuntimeError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    sys.exit(main())
