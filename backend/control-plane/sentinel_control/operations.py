"""Derive changes from retained evidence and process durable offline analysis jobs."""
import argparse
from datetime import datetime
import json
import os
import secrets
import time

from sentinel_agent.evidence import digest
from . import analyze, isolated, lifecycle, sync
from .store import Store, database_path


def compare(before, after):
    def index(report):
        return {c["ref"]: {key: c.get(key) for key in
                ("ref", "kind", "name", "version", "ecosystem", "loaded", "executed", "dynamic_imports")}
                for c in report["inventory"]}
    old, new = index(before), index(after)
    return {"before": before["metadata"]["evidence_hash"], "after": after["metadata"]["evidence_hash"],
            "added": [new[k] for k in sorted(new.keys() - old.keys())],
            "removed": [old[k] for k in sorted(old.keys() - new.keys())],
            "changed": [{"before": old[k], "after": new[k]} for k in sorted(old.keys() & new.keys())
                        if old[k] != new[k]]}


def timeline(db, agent):
    with db._lock:
        rows = db._db.execute("SELECT r.id FROM results r JOIN workload_captures c ON c.result_id=r.id "
                              "WHERE agent_id=? ORDER BY r.id DESC LIMIT 100", (agent,)).fetchall()
    entries = []
    for row in rows:
        raw = db.get_capture(agent, row["id"])
        data = json.loads(raw)
        try:
            stamp = datetime.fromisoformat(data["acquired_at"].replace("Z", "+00:00"))
            if not stamp.tzinfo:
                continue
        except (ValueError, KeyError, AttributeError):
            continue
        target = data["target"]
        ctx = data.get("context") or {}
        packages = data.get("node_packages", data.get("java_packages", data.get("runtime_packages", [])))
        modules = set(data.get("python_top_level", [])) | {p["name"] for p in packages}
        key = (ctx.get("deployment") or target["system"], target["process"], ctx.get("namespace"),
               ctx.get("cluster"), ctx.get("cloud_account"))
        entries.append((stamp, row["id"], key, target, modules, digest(raw.encode())))
    previous, instances, events = {}, {}, []
    for stamp, cid, key, target, loaded, artifact in sorted(entries):
        prior = previous.get(key, {})
        instance = target.get("instance_id")
        identity = (key, target["system"], target["pid"], instance, target.get("container_id"))
        last = instances.get(identity) if instance else None
        same = last is not None
        events.append({"capture_id": cid, "timestamp": stamp.isoformat(), "target": target, "artifact": artifact,
                       "instance_changed": bool(prior.get("instance_id") and instance and instance != prior["instance_id"]),
                       "container_changed": bool(prior.get("container_id") and target.get("container_id")
                                                 and prior["container_id"] != target["container_id"]),
                       "loaded": sorted(loaded - last if same else loaded),
                       "no_longer_loaded": sorted(last - loaded) if same else []})
        previous[key] = target
        if instance:
            instances[identity] = loaded
    return events


def enqueue(db, owner, agent, capture):
    job = secrets.token_hex(16)
    with db._lock, db.transaction():
        lifecycle.exclusive(db)
        if not db.get_capture(agent, capture):
            raise ValueError("Missing capture")
        if not lifecycle.capacity(db):
            raise ValueError("Analysis queue full")
        db._db.execute("INSERT INTO analysis_jobs (id,owner,agent,capture,status,created,feed_id) "
                       "VALUES (?,?,?,?,'queued',?,?)", (job, owner, agent, capture, time.time(), sync.active(db)))
    return job


def job_status(db, owner, job):
    with db._lock:
        row = db._db.execute("SELECT id,status,report_id FROM analysis_jobs WHERE id=? AND owner=?",
                             (job, owner)).fetchone()
    return dict(row) if row else None


def work(db):
    now, claim = time.time(), secrets.token_hex(16)
    eligible = "(status='queued' OR (status='running' AND lease<?))"
    with db._lock, db.transaction():
        if not db.postgres:
            db._db.execute("BEGIN IMMEDIATE")
        row = db._db.execute(f"SELECT * FROM analysis_jobs WHERE {eligible} ORDER BY created LIMIT 1"
                             + (" FOR UPDATE SKIP LOCKED" if db.postgres else ""), (now,)).fetchone()
        if not row:
            return False
        if not db._db.execute(f"UPDATE analysis_jobs SET status='running',claim=?,lease=? WHERE id=? AND {eligible}",
                              (claim, now + 300, row["id"], now)).rowcount:
            return False
    try:
        raw = db.get_capture(row["agent"], row["capture"])
        if not raw:
            raise ValueError("Missing capture")
        receipt = db.capture_receipt(row["agent"], row["capture"])
        production = os.getenv("SENTINEL_PRODUCTION") == "1"
        if production or receipt:
            from sentinel_agent.receipt import verify
            verify(receipt, raw.encode(), row["agent"])
        execute = isolated.execute if production else analyze.analyze_bytes
        result = execute(raw.encode(), sync.pinned(db, row["feed_id"]), receipt=receipt)
        db.save_report(row["owner"], f"capture-{row['capture']}.json", result, claim=claim)
    except (ValueError, KeyError, TypeError, RuntimeError, OSError):
        with db._lock, db.transaction():
            db._db.execute("UPDATE analysis_jobs SET status='failed' WHERE claim=? AND status='running'", (claim,))
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db")
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--retention-days", type=int, default=os.environ.get("SENTINEL_RETENTION_DAYS"))
    args = parser.parse_args()
    if args.retention_days is not None and args.retention_days < 1:
        parser.error("Retention requires at least one day")
    args.db = database_path(args.db)
    if not args.db or args.db == ":memory:":
        parser.error("Use a persistent database")
    db = Store(args.db)
    worker = secrets.token_hex(8)
    heartbeat = cleanup = 0
    while True:
        if time.monotonic() >= heartbeat:
            lifecycle.pulse(db, worker)
            heartbeat = time.monotonic() + 15
        if args.retention_days and time.monotonic() >= cleanup:
            lifecycle.expire(db, args.retention_days)
            cleanup = time.monotonic() + 300
        handled = work(db)
        if args.once:
            return
        if not handled:
            time.sleep(2)


def inventory_delta(db, agent, capture, baseline=None):
    """Compare two retained snapshots for the same collector and process lifetime."""
    def read(key):
        raw = db.get_capture(agent, key)
        if not raw:
            raise ValueError("Missing snapshot")
        data = json.loads(raw)
        target = data.get("target", {})
        rows = analyze.components(data, "recovered")
        return target, data["acquired_at"], digest(raw.encode()), {item["ref"]: item for item in rows}

    target, stamp, artifact, current = read(capture)
    prior, base = {}, None
    if baseline is not None:
        old, start, base, prior = read(baseline)
        if (not target.get("instance_id") or old != target or not 0 < target.get("pid", 0) or
                datetime.fromisoformat(start.replace("Z", "+00:00")) >= datetime.fromisoformat(stamp.replace("Z", "+00:00"))):
            raise ValueError("Expected an earlier snapshot of this instance")
    return dict(target=target, acquired_at=stamp, baseline=base, artifact=artifact,
                upsert=[current[k] for k in sorted(current) if prior.get(k) != current[k]],
                removed=sorted(prior.keys() - current.keys()), total=len(current))
