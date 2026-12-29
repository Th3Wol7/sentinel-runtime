"""Bounded queue operations. Automatic retention is disabled by default."""
import time


def exclusive(db):
    if db.postgres:
        db._db.execute("SELECT pg_advisory_xact_lock(42819611)")
    else:
        db._db.execute("BEGIN IMMEDIATE")


def capacity(db):
    count = db._db.execute("SELECT count(*) AS n FROM analysis_jobs WHERE status IN ('queued','running')")
    return count.fetchone()["n"] < 1000


def retry(db, owner, job):
    with db._lock, db.transaction():
        exclusive(db)
        if not capacity(db):
            return False
        return bool(db._db.execute(
            "UPDATE analysis_jobs SET status='queued',claim=NULL,lease=NULL,created=? "
            "WHERE owner=? AND id=? AND status='failed' AND EXISTS "
            "(SELECT 1 FROM workload_captures WHERE result_id=analysis_jobs.capture)",
            (time.time(), owner, job)).rowcount)


def pulse(db, worker):
    with db._lock, db.transaction():
        db._db.execute("INSERT INTO workers(id,seen) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET seen=excluded.seen",
                       (worker, time.time()))


def metrics(db):
    now = time.time()
    with db._lock:
        rows = db._db.execute("SELECT status,count(*) AS n,min(created) AS oldest FROM analysis_jobs GROUP BY status")
        counts = {r["status"]: dict(r) for r in rows.fetchall()}
        failed = db._db.execute("SELECT id,owner,created FROM analysis_jobs WHERE status='failed' "
                                "ORDER BY created DESC,id LIMIT 100").fetchall()
        expired = db._db.execute("SELECT count(*) AS n FROM analysis_jobs WHERE status='running' AND lease<?",
                                 (now,)).fetchone()["n"]
        workers = db._db.execute("SELECT id,seen FROM workers WHERE seen>? ORDER BY seen DESC", (now-86400,)).fetchall()
    return dict(counts={s: counts.get(s, {}).get("n", 0) for s in ("queued", "running", "complete", "failed")},
                expired_leases=expired, oldest_wait_seconds=max(0, now-counts.get("queued", {}).get("oldest", now)),
                failed=[dict(row) for row in failed],
                workers=[dict(row, stale=now-row["seen"] > 310) for row in workers])


def expire(db, days):
    if type(days) is not int or days < 1:
        raise ValueError("Retention requires a positive day count")
    cutoff = time.time() - days * 86400
    with db._lock, db.transaction():
        exclusive(db)
        sql = db._db.execute
        jobs = sql("DELETE FROM analysis_jobs WHERE id IN (SELECT id FROM analysis_jobs "
                   "WHERE status IN ('complete','failed') AND created<? AND "
                   "NOT EXISTS (SELECT 1 FROM reports WHERE id=analysis_jobs.report_id AND ts>=?) "
                   "ORDER BY created LIMIT 500)", (cutoff, cutoff)).rowcount
        reports = sql("DELETE FROM reports WHERE id IN (SELECT id FROM reports WHERE ts<? AND "
                      "NOT EXISTS (SELECT 1 FROM analysis_jobs WHERE report_id=reports.id) "
                      "ORDER BY ts LIMIT 500)", (cutoff,)).rowcount
        ids = sql("SELECT result_id FROM workload_captures JOIN results ON results.id=result_id "
                  "WHERE ts<? AND NOT EXISTS (SELECT 1 FROM analysis_jobs WHERE capture=result_id) "
                  "ORDER BY ts LIMIT 500", (cutoff,)).fetchall()
        for row in ids:
            sql("DELETE FROM workload_captures WHERE result_id=?", (row["result_id"],))
            sql("DELETE FROM capture_keys WHERE result_id=?", (row["result_id"],))
            sql("DELETE FROM results WHERE id=?", (row["result_id"],))
        sql("DELETE FROM workers WHERE seen<?", (time.time()-86400,))
        sql("DELETE FROM sessions WHERE expires<?", (time.time(),))
        counts = dict(jobs=jobs, reports=reports, captures=len(ids))
        if any(counts.values()):
            sql("INSERT INTO audit(ts,actor,action,target) VALUES(?,?,?,?)",
                (time.time(), "worker", "retention", str(counts)))
        return counts
