"""Synchronize exact PyPI, npm and Maven versions explicitly approved for external lookup."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path

from sentinel_agent import vulns
from sentinel_vulnintel import osv
from sentinel_agent.evidence import digest
from . import analyze, intelligence
from .store import Store, database_path


def refresh(db, captures):
    captures = list(captures)
    pairs = {(vulns.normalize(row["name"]), row["version"])
             for capture in captures for row in analyze.components(capture, "recovered")
             if row["ecosystem"] == "PyPI" and row["version"] and vulns.version_key(row["version"]) is not None}
    runtime = {(row["ecosystem"], row["name"], row["version"]) for capture in captures
               for row in analyze.components(capture, "recovered")
               if row["kind"] == "distribution" and row["version"] and
               (row["ecosystem"] == "npm" or row["attribution"] == "jvm_maven_metadata")}
    if not pairs and not runtime:
        raise ValueError("No supported versions to synchronize")
    started = datetime.now(timezone.utc)
    records = {(name, version): vulns.match_online(name, version) for name, version in sorted(pairs)}
    for ecosystem, name, version in sorted(runtime):
        records[(ecosystem + ":" + name, version)] = osv.query(name, version, ecosystem)
    intelligence.enrich(records)
    feed = {"PyPI": analyze.default_feed()["PyPI"], "osv_versions": {}, "synced_at": started.isoformat()}
    for (name, version), rows in records.items():
        feed["osv_versions"].setdefault(name, {})[version] = sorted(rows, key=lambda r: r["id"])
    # A failed lookup never replaces the last complete OSV snapshot.
    with db._lock, db.transaction():
        db._db.execute("INSERT INTO advisory_snapshots (id,started,payload) VALUES (?,?,?)",
                       (digest(feed), started.timestamp(), json.dumps(feed)))
    return feed


def active(db):
    with db._lock:
        row = db._db.execute("SELECT id,started FROM advisory_snapshots ORDER BY started DESC,id LIMIT 1").fetchone()
    if row:
        age = datetime.now(timezone.utc).timestamp() - row["started"]
        if not 0 <= age <= int(os.getenv("SENTINEL_FEED_MAX_AGE", "86400")):
            raise ValueError("Advisory snapshot expired or future dated")
        return row["id"]
    if os.getenv("SENTINEL_PRODUCTION") == "1":
        raise ValueError("Synchronize an advisory snapshot first")
    return None


def pinned(db, key):
    if not key:
        if os.getenv("SENTINEL_PRODUCTION") == "1":
            raise ValueError("Unpinned job")
        return analyze.default_feed()
    with db._lock:
        row = db._db.execute("SELECT payload FROM advisory_snapshots WHERE id=?", (key,)).fetchone()
    if not row or digest(feed := json.loads(row["payload"])) != key:
        raise ValueError("Missing or altered advisory snapshot")
    return feed


def current(db):
    return pinned(db, active(db))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db")
    parser.add_argument("--export", type=Path, help="write a private replay feed")
    parser.add_argument("--snapshot", help="export an existing digest instead of synchronizing")
    parser.add_argument("captures", type=Path, nargs="*")
    args = parser.parse_args()
    path = database_path(args.db)
    if not path or path == ":memory:" or (args.snapshot and (args.captures or not args.export)):
        parser.error("Choose a persistent store and either captures or --snapshot with --export")
    db = Store(path)
    feed = pinned(db, args.snapshot) if args.snapshot else refresh(db, (json.loads(p.read_bytes()) for p in args.captures))
    if args.export:
        with os.fdopen(os.open(args.export, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as out:
            json.dump(feed, out, sort_keys=True)
    print(digest(feed), feed["synced_at"], len(feed["osv_versions"]), "packages")


if __name__ == "__main__":
    main()
