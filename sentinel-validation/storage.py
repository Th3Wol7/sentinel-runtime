"""Exercise independent workers and repeated graph publication on disposable local databases."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import os
import secrets
import subprocess
import time

import neo4j
import psycopg

from sentinel_control import graphdb, operations, replay
from sentinel_control.store import Store


@contextmanager
def database(image, port, variable, credential):
    cid = subprocess.check_output(
        ["docker", "run", "--detach", "--publish", f"127.0.0.1::{port}", "--env", variable, image],
        env={**os.environ, variable: credential}, text=True
    ).strip()
    try:
        address = subprocess.check_output(["docker", "port", cid, str(port)], text=True).strip()
        if not address.startswith("127.0.0.1:"):
            raise RuntimeError("Expected loopback database")
        yield address
    finally:
        subprocess.run(["docker", "rm", "--force", "--volumes", cid], check=True, stdout=subprocess.DEVNULL)


def workers(url):
    for attempt in range(90):
        try:
            db = Store(url)
            break
        except psycopg.OperationalError:
            if attempt == 89:
                raise
            time.sleep(1)
    owner = secrets.token_hex(8)
    db.create_user(owner, secrets.token_hex())
    agent, _ = db.enroll("fixture", "1")
    raw = json.dumps({"target": {"system": "local", "pid": 1, "process": "orders"},
                      "acquired_at": "2026-01-02T00:00:00Z", "inventory": True,
                      "distributions": ["widget"], "python_top_level": ["widget"], "versions": {"widget": "1"}})
    db.add_result(agent, {"capture_json": raw})
    capture = db.get_results(agent)[0]["capture_id"]
    jobs = [operations.enqueue(db, owner, agent, capture) for _ in range(32)]

    def drain(_):
        worker = Store(url)
        while operations.work(worker):
            pass

    with ThreadPoolExecutor(4) as pool:
        list(pool.map(drain, range(4)))
    reports = Store(url).list_reports(owner)
    assert len(reports) == len(jobs)
    assert {r["id"] for r in reports} == {operations.job_status(db, owner, j)["report_id"] for j in jobs}
    rid = reports[0]["id"]
    assert db.get_report("other", rid) is None
    report = db.get_report(owner, rid)
    try:
        db._db.execute("UPDATE reports SET name=? WHERE id=?", ("edited", rid))
    except psycopg.errors.RaiseException as error:
        assert "cannot be updated" in str(error)
    else:
        raise AssertionError("Saved report was mutable")
    db.delete_user(owner)
    assert not db.list_reports(owner)
    return replay.verify(report, raw.encode(), allow_partial=True), report["graph"]


def main():
    password = secrets.token_hex()
    with database("postgres:16-alpine", 5432, "POSTGRES_PASSWORD", password) as pg:
        key, graph = workers(f"postgresql://postgres:{password}@{pg}/postgres")
    with database("neo4j:5-community", 7687, "NEO4J_AUTH", "neo4j/" + password) as address:
        with neo4j.GraphDatabase.driver("bolt://" + address, auth=("neo4j", password),
                                        max_transaction_retry_time=120) as driver:
            with driver.session(database="neo4j") as session:
                for _ in range(2):
                    session.execute_write(graphdb.publish, key, graph)
                assert session.run("MATCH (v:SentinelNode) RETURN count(v)").single()[0] == len(graph["nodes"])
                assert session.run("MATCH ()-[r:SENTINEL_LINK]->() RETURN count(r)").single()[0] == len(graph["edges"])
    print("32 private PostgreSQL reports, four workers, replay and repeated Neo4j publication passed")


if __name__ == "__main__":
    main()
