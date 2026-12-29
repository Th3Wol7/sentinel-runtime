"""Compare a frozen application environment with Syft, unprofiled runs and pip-audit."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time


HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "web_workload.py"
PINS = HERE / "web_requirements.txt"


def run(*args, allowed=(0,)):
    start = time.perf_counter()
    proc = subprocess.run(args, stdout=subprocess.PIPE, env={
        k: v for k, v in os.environ.items() if k.upper() not in {"PYTHONHOME", "PYTHONPATH"}
    })
    if proc.returncode not in allowed:
        proc.check_returncode()
    return proc.stdout, round((time.perf_counter() - start) * 1000)


def audit(requirements, findings):
    raw, _ = run("uvx", "pip-audit", "--no-deps", "--disable-pip", "-r", requirements,
                 "-f", "json", allowed=(0, 1))
    packages = json.loads(raw)["dependencies"]
    if any("skip_reason" in dep for dep in packages):
        raise ValueError("Incomplete scanner coverage")
    external = [(dep["name"], {v["id"], *v.get("aliases", [])})
                for dep in packages for v in dep["vulns"]]
    internal = [(f["distribution"], {f["cve"], *f["aliases"]}) for f in findings]

    def missing(left, right):
        return sorted(sorted(ids) for name, ids in left
                      if not any(name == other and ids & aliases for other, aliases in right))

    return {"pip_audit": len(external), "sentinel": len(internal),
            "pip_audit_only": missing(external, internal), "sentinel_only": missing(internal, external)}


def benchmark(args, folder):
    expected = dict(line.split("==") for line in PINS.read_text().splitlines())
    site, _ = run(args.python, "-c", "import sysconfig; print(sysconfig.get_path('purelib'))")
    build = folder / "build.cdx.json"
    _, elapsed = run(args.syft, "scan", "dir:" + site.decode().strip(), "-q", "-o", f"cyclonedx-json={build}")
    print("Syft ms", elapsed, flush=True)
    for app in ("flask", "django"):
        out = folder / app
        reference, _ = run(args.python, SCRIPT, app, "--reference")
        truth = set(json.loads(reference))
        _, base = run(args.python, SCRIPT, app)
        _, total = run(args.sentinel, "run", "--python", args.python, "--out", out,
                       "--build", build, "--online", SCRIPT, app)
        run(args.sentinel, "verify", out)
        report = json.loads((out / "report.json").read_bytes())
        items = [c for c in report["inventory"] if c["kind"] == "distribution"]
        loaded = {c["name"] for c in items if c["loaded"]}
        changes = report["comparison"]["components"]
        if ({c["name"]: c["version"] for c in items} != expected or len(changes) != len(expected)
                or any(c["status"] != "matched" for c in changes)):
            raise ValueError("Environment, pins and Syft disagree")
        if not any(c["name"] == "requests" and "requests" in c["dynamic_imports"] for c in items):
            raise ValueError("Missing dynamic import")
        print(app, {"packages": len(expected), "TP": len(loaded & truth), "FP": sorted(loaded - truth),
                    "FN": sorted(truth - loaded), "TN": len(expected.keys() - truth - loaded),
                    "baseline_ms": base, "end_to_end_ms": total}, audit(PINS, report["findings"]), flush=True)
        if loaded != truth or any(c["loaded"] and c["attribution"] != "file_record" for c in items):
            raise ValueError("Loaded package attribution mismatch")

    # Metadata only. Never install or import the historical version.
    pin = folder / "historical.txt"
    pin.write_text("requests==2.25.0")
    raw = folder / "synthetic.json"
    raw.write_text(json.dumps({"inventory": True, "versions": {"requests": "2.25.0"},
                               "target": {"system": "synthetic", "pid": 1, "process": "fixture"},
                               "acquired_at": "2026-01-01T00:00:00Z"}))
    out = folder / "historical"
    run(args.sentinel, "analyze", "--online", "--out", out, raw)
    run(args.sentinel, "verify", out)
    findings = json.loads((out / "report.json").read_bytes())["findings"]
    print("Historical metadata", audit(pin, findings))
    if not findings or any(f["loaded"] or f["observed_calls"] for f in findings):
        raise ValueError("Expected version matches without runtime activity")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--python", required=True)
    parser.add_argument("--sentinel", default="sentinel")
    parser.add_argument("--syft", default="syft")
    with tempfile.TemporaryDirectory() as directory:
        benchmark(parser.parse_args(), Path(directory))
