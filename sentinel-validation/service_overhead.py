"""Measure sustained HTTP traffic with and without the periodic Node collector."""
import argparse
import http.client
import json
from pathlib import Path
import statistics
import subprocess
import os
import tempfile
import time

import psutil


SCRIPT = """
require('fixture');
const http = require('node:http');
const server = http.createServer((req, res) => res.end('ok'));
server.listen(0, '127.0.0.1', () => console.log(server.address().port));
"""


def measure(duration, rate, instrumented):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        fixture = root / "node_modules/fixture"
        fixture.mkdir(parents=True)
        (fixture / "index.js").write_text("module.exports = 1")
        (fixture / "package.json").write_text('{"name":"fixture","version":"1.0.0"}')
        (root / "server.cjs").write_text(SCRIPT)
        command = ["node"]
        env = os.environ.copy()
        if instrumented:
            collector = Path(__file__).resolve().parents[1] / "backend/control-plane/sentinel_control/commonjs.cjs"
            command.extend(["--require", str(collector)])
            env.update(SENTINEL_CAPTURE_PATH=str(root / "sample"), SENTINEL_SAMPLE_MS="1000")
        child = subprocess.Popen(command + ["server.cjs"], cwd=root, stdout=subprocess.PIPE, env=env)
        try:
            port = int(child.stdout.readline())
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            target = psutil.Process(child.pid)
            cpu = sum(target.cpu_times()[:2])
            start = time.perf_counter()
            latency, rss = [], []
            while time.perf_counter() - start < duration:
                tick = time.perf_counter()
                conn.request("GET", "/")
                response = conn.getresponse()
                if response.status != 200 or response.read() != b"ok":
                    raise RuntimeError("Unexpected HTTP response")
                latency.append(1000 * (time.perf_counter()-tick))
                rss.append(target.memory_info().rss)
                time.sleep(max(0, start+len(latency)/rate-time.perf_counter()))
            elapsed = time.perf_counter()-start
            cpu = sum(target.cpu_times()[:2])-cpu
            samples = [json.loads(p.read_bytes()) for p in root.glob("sample.*.json")]
            if instrumented:
                assert samples and all(s["target"]["pid"] == child.pid and
                                       s["node_packages"][0]["name"] == "fixture" for s in samples)
            return dict(instrumented=instrumented, seconds=elapsed, requests=len(latency), captures=len(samples),
                        cpu_seconds=cpu, median_rss_bytes=statistics.median(rss),
                        p95_ms=sorted(latency)[int(len(latency)*.95)])
        finally:
            child.terminate()
            child.wait(timeout=10)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=300)
    parser.add_argument("--rate", type=int, default=20)
    parser.add_argument("--pairs", type=int, default=3)
    args = parser.parse_args()
    if args.seconds < 3 or min(args.rate, args.pairs) < 1:
        parser.error("Use at least three seconds and positive counts")
    for i in range(args.pairs):
        for enabled in (bool(i % 2), not i % 2):
            print(json.dumps(measure(args.seconds, args.rate, enabled)), flush=True)
