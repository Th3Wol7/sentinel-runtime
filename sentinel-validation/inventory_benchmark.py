"""Run in a fresh checkout with python -S. Pass an optional Syft executable path."""
import importlib
import json
import os
from pathlib import Path
from statistics import median
import subprocess
import sys
import tempfile
from time import perf_counter

BACKEND = Path(__file__).resolve().parents[1] / "backend"
sys.path[:0] = [str(BACKEND / p) for p in ("agent", "control-plane", "graph-engine", "reachability", "vulnintel")]

from sentinel_agent.capture import snapshot
from sentinel_control.analyze import analyze_bytes, default_feed


PACKAGES = {"ordinary": "ordinary", "late": "late", "aliasdist": "different", "unused": "unused",
            "pyyaml": "yaml", "requests": "requests", "private": "_private", "brief": "brief",
            "importonly": "importonly"}


def workload():
    for module in ("ordinary", "different", "yaml", "_private", "brief", "loose", "late"):
        importlib.import_module(module).ping()
    importlib.import_module("importonly")
    del sys.modules["brief"]


def install(root, name, module):
    info = root / f"{name}-1.0.dist-info"
    info.mkdir()
    (info / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: 1.0\n")
    (info / "top_level.txt").write_text(module + "\n")
    (info / "RECORD").write_text(module + ".py,,\n")


def measure(action):
    times = []
    for _ in range(7):
        start = perf_counter()
        result = action()
        times.append(1000 * (perf_counter() - start))
    return result, round(median(times), 2)


def run(root):
    # Exclude editable project metadata after importing the code under test.
    sys.path[:] = [str(root)] + [path for path in sys.path if Path(path).parent != BACKEND]
    for module in [*PACKAGES.values(), "loose"]:
        (root / (module + ".py")).write_text("def ping(): return 1\n")
    for name, module in PACKAGES.items():
        install(root, name, module)
    feed = default_feed()
    capture = snapshot(workload)
    report = analyze_bytes(json.dumps(capture).encode(), feed)
    rows = {c["name"]: c for c in report["inventory"] if c["kind"] == "distribution"}
    assert set(rows) == set(PACKAGES), "Use python -S in a checkout without generated package metadata"
    assert all(c["version"] == "1.0" for c in rows.values())
    assert any(c["name"] == "loose" and c["kind"] == "module" for c in report["inventory"])
    resident = set(PACKAGES) - {"requests", "unused", "brief"}
    called = set(PACKAGES) - {"requests", "unused", "importonly"}
    assert {n for n, c in rows.items() if c["loaded"]} == resident
    assert {n for n, c in rows.items() if c["executed"]} == called | {"importonly"}
    assert {n for n, c in rows.items() if any(m + ".ping" in capture["executed"]
                                             for m in c["trace_evidence"])} == called
    print("Distributions 9/9, resident 6/6, module execution 7/7, explicit calls 6/6")
    if len(sys.argv) > 1:
        output = subprocess.check_output([sys.argv[1], "scan", "dir:" + str(root), "-q", "-o", "syft-json"],
                                         env=dict(os.environ, SYFT_CHECK_FOR_APP_UPDATE="false"))
        assert {(i["name"], i["version"]) for i in json.loads(output)["artifacts"]} == {(n, "1.0") for n in rows}
        print("Syft package and version parity 9/9")
    previous = len(PACKAGES)
    for size in (9, 109, 1009):
        for i in range(previous, size):
            install(root, f"extra{i}", f"extra{i}")
        previous = size
        snapshot()
        data, capture_ms = measure(snapshot)
        raw = json.dumps(data).encode()
        result, analysis_ms = measure(lambda: analyze_bytes(raw, feed))
        assert sum(c["kind"] == "distribution" for c in result["inventory"]) == size
        print(size, "distributions, median ms for capture and analysis", capture_ms, analysis_ms)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        run(Path(directory))
