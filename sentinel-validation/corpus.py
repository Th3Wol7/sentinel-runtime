"""Linux offline comparison. psutil is needed only by the measurement harness."""
import argparse
import json
import os
from pathlib import Path
import resource
import shutil
import statistics
import subprocess
import tempfile
import time

import psutil


ROOT = Path(__file__).resolve().parent


def measure(command):
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    start = time.perf_counter()
    peak = 0
    with subprocess.Popen(command, stdout=subprocess.DEVNULL) as proc:
        process = psutil.Process(proc.pid)
        while proc.poll() is None:
            try:
                tree = [process, *process.children(recursive=True)]
                peak = max(peak, sum(p.memory_info().rss for p in tree))
            except psutil.NoSuchProcess:
                continue
            time.sleep(0.005)
        if proc.returncode or not peak:
            raise RuntimeError(f"Invalid run: {command}")
    wall = time.perf_counter() - start
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    cpu = after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime
    return [round(wall * 1000, 1), round(cpu * 1000, 1), round(peak / 2**20, 1)]


def summarize(samples):
    return [[statistics.median(values), min(values), max(values)] for values in zip(*samples)]


def evaluate(name, plain, options, workload, baseline, truth, folder):
    samples = {"plain": [], "capture": []}
    expected = None
    for trial in range(6):
        out = folder / f"{name}-{trial}"
        for mode in (["plain", "capture"] if trial % 2 else ["capture", "plain"]):
            command = plain if mode == "plain" else ["sentinel", "run", "--out", out, *options]
            stats = measure([*command, *workload])
            if trial:
                samples[mode].append(stats)
        subprocess.run(["sentinel", "verify", out], check=True, stdout=subprocess.DEVNULL)
        report = json.loads((out / "report.json").read_bytes())
        rows = report["inventory"]
        packages = {c["name"]: c["version"] for c in rows if c["kind"] == "distribution"}
        loaded = {c["name"] for c in rows if c["kind"] == "distribution" and c["loaded"]}
        if name != "node" and (packages != baseline or not any(
                c["name"] == "requests" and "requests" in c["dynamic_imports"] for c in rows)):
            raise ValueError("Installed inventory or late import changed")
        if any(baseline.get(k) != v for k, v in packages.items()):
            raise ValueError("Version outside static baseline")
        unresolved = sum(c["kind"] == "module" and bool(c["loaded"]) for c in rows)
        observations = (loaded, unresolved)
        if expected is not None and observations != expected:
            raise ValueError("Unstable observations")
        expected = observations
    tp = len(truth & loaded)
    print(json.dumps({"workload": name, "static": len(baseline), "tp": tp, "fp": sorted(loaded - truth),
                      "fn": sorted(truth - loaded), "precision": tp / len(loaded) if loaded else 0,
                      "recall": tp / len(truth), "unresolved": unresolved, "resident": unresolved + len(loaded),
                      "stats": {key: summarize(values) for key, values in samples.items()}}), flush=True)
    if truth != loaded:
        raise ValueError("Unexpected loaded set")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--python", required=True)
    parser.add_argument("--node-root", type=Path, required=True)
    args = parser.parse_args()
    for key in ("PYTHONPATH", "PYTHONHOME", "NODE_OPTIONS", "NODE_PATH"):
        os.environ.pop(key, None)
    pins = dict(line.split("==") for line in (ROOT / "web_requirements.txt").read_text().splitlines())
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        for app in ("flask", "django"):
            workload = [ROOT / "web_workload.py", app]
            truth = set(json.loads(subprocess.check_output([args.python, *workload, "--reference"])))
            if not truth or not truth <= pins.keys():
                raise ValueError("Invalid reference")
            evaluate(app, [args.python], ["--python", args.python], workload, pins, truth, folder)
        baseline = {"ms": "2.1.3", "picocolors": "1.1.1", "is-number": "7.0.0"}
        lock = json.loads((args.node_root / "package-lock.json").read_bytes())
        installed = {path.removeprefix("node_modules/"): pkg["version"]
                     for path, pkg in lock["packages"].items() if path}
        if installed != baseline:
            raise ValueError("Unexpected npm dependencies")
        with tempfile.TemporaryDirectory(dir=args.node_root) as stage:
            script = shutil.copy(ROOT / "late.cjs", stage)
            evaluate("node", ["node"], ["--node"], [script], baseline, {"ms", "picocolors"}, folder)


if __name__ == "__main__":
    main()
