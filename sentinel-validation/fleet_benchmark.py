"""Exercise a private, disposable fleet over HTTP with independent analysis workers."""
import argparse
import concurrent.futures
import json
import logging
import secrets
import statistics
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

from werkzeug.serving import make_server
from sentinel_agent.evidence import digest
from sentinel_control import operations
from sentinel_control.server import create_app
from sentinel_control.store import Store


def run(db_path, agents, clients):
    db = Store(db_path)
    secret = secrets.token_hex()
    server = make_server("127.0.0.1", 0, create_app(db, secret, secrets.token_hex()), threaded=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}/v1"
    fleet = [db.enroll(f"host-{i}", "1.0.0") for i in range(agents)]

    def request(path, token, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url + path, data=data, headers={"Authorization": "Bearer " + token,
                                                                   "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=60) as response:
            return json.load(response)

    def heartbeat(pair):
        agent, token = pair
        start = time.perf_counter()
        response = request("/agents/" + agent + "/heartbeat", token, {"version": "1.0.0"})
        assert response == {"config": {}, "command": None}
        return (time.perf_counter() - start) * 1000

    def submit(index):
        agent, token = fleet[index]
        target = dict(system=f"host-{index}", pid=1000+index, process="orders")
        timestamp = "2026-01-01T00:00:00Z"
        versions = {f"package{i}": "1" for i in range(100)}
        raw = json.dumps(dict(target=target, acquired_at=timestamp, versions=versions, inventory=True,
                              distributions=list(versions), python_top_level=list(versions)[:10]))
        key = digest(raw.encode())
        base = "/agents/" + agent
        assert request(base + "/results", token, dict(target=target, acquired_at=timestamp,
                                                       capture_json=raw, evidence_hash=key))["ok"]
        capture = request(base + "?summary=1", secret)["results"][0]["capture_id"]
        return request(f"{base}/captures/{capture}/jobs", secret, {})["id"], key

    def drain(_):
        worker = Store(db_path)
        while operations.work(worker):
            pass

    try:
        with concurrent.futures.ThreadPoolExecutor(clients) as pool:
            start = time.perf_counter()
            latency = sorted(pool.map(heartbeat, fleet))
            duration = time.perf_counter() - start
            assert len(latency) == agents and all(a["last_seen"] for a in db.list_agents())
            start = time.perf_counter()
            jobs = list(pool.map(submit, range(min(agents, 50))))
            list(pool.map(drain, range(4)))
            for job, key in jobs:
                status = request("/jobs/" + job, secret)
                assert status["status"] == "complete"
                report = request("/reports/" + status["report_id"], secret)
                assert report["metadata"]["evidence_hash"] == key and len(report["inventory"]) == 100
            assert len(request("/reports", secret)["reports"]) == len(jobs)
            return agents / duration, latency[int(agents*.95)], time.perf_counter() - start
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--agents", type=int, default=1000)
    parser.add_argument("--clients", type=int, default=8)
    args = parser.parse_args()
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    with tempfile.TemporaryDirectory() as tmp:
        runs = [run(str(Path(tmp) / f"{i}.db"), args.agents, args.clients) for i in range(5)]
        for key, values in zip(("heartbeats/s", "heartbeat p95 ms", "upload to verified reports s"), zip(*runs)):
            print(key, "median/min/max", [round(x, 2) for x in (statistics.median(values), min(values), max(values))])
