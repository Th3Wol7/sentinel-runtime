"""Run against a dedicated disposable PostgreSQL database, never production."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import os
import statistics
import time

from sentinel_control import operations, lifecycle
from sentinel_control.store import Store


def run(seconds, count, clients, period):
    url = os.environ["SENTINEL_BENCH_DATABASE"]
    if not url.startswith("postgresql://") or not url.endswith("/sentinel_soak"):
        raise ValueError("Use a dedicated sentinel_soak database")
    db = Store(url)
    if db.list_agents():
        raise ValueError("Use a fresh database")
    fleet = [db.enroll(f"load-{i}", "1.0.0")[0] for i in range(count)]
    stores = [Store(url) for _ in range(clients)]
    latencies = []
    start = time.perf_counter()
    rounds = 0

    def beat(i):
        timings = []
        for agent in fleet[i::clients]:
            before = time.perf_counter()
            stores[i].heartbeat(agent, "1.0.0", "ok")
            timings.append(1000 * (time.perf_counter() - before))
        return timings

    with ThreadPoolExecutor(clients) as pool:
        while time.perf_counter() - start < seconds or not rounds:
            tick = time.perf_counter()
            for values in pool.map(beat, range(clients)):
                latencies.extend(values)
            agent = fleet[rounds % count]
            raw = json.dumps(dict(target=dict(pid=1, process="fixture", system=agent),
                                  acquired_at=datetime.now(timezone.utc).isoformat(),
                                  python_top_level=["demo"], distributions=["demo"], versions={"demo": "1"}))
            payload = {"capture_json": raw, "loaded": ["demo"]}
            rid = db.add_result(agent, payload)
            assert db.add_result(agent, payload) == rid
            job = operations.enqueue(db, "bench", agent, rid)
            if not rounds:
                # Simulate a worker disappearing after it took a lease.
                db._db.execute("UPDATE analysis_jobs SET status='running',lease=0 WHERE id=?", (job,))
                assert lifecycle.metrics(db)["expired_leases"] == 1
            assert operations.work(stores[0])
            result = operations.job_status(db, "bench", job)
            assert result["status"] == "complete"
            assert db.get_report("bench", result["report_id"])["inventory"][0]["name"] == "demo"
            rounds += 1
            print(json.dumps(dict(rounds=rounds, heartbeats=len(latencies))), flush=True)
            time.sleep(max(0, min(period-(time.perf_counter()-tick), seconds-(time.perf_counter()-start))))
    assert len(latencies) == rounds * count and all(a["last_seen"] for a in db.list_agents())
    assert len(db.list_reports("bench")) == rounds
    print(json.dumps(dict(seconds=time.perf_counter()-start, reports=rounds, heartbeats=len(latencies),
                          median_ms=statistics.median(latencies), p95_ms=sorted(latencies)[int(.95*len(latencies))])))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=3600)
    parser.add_argument("--agents", type=int, default=1000)
    parser.add_argument("--clients", type=int, default=8)
    parser.add_argument("--period", type=int, default=30)
    args = parser.parse_args()
    if min(vars(args).values()) < 1:
        parser.error("Use positive settings")
    run(args.seconds, args.agents, args.clients, args.period)
