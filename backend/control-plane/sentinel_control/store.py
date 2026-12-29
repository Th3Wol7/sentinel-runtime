"""Agent registry backed by SQLite (stdlib only).

Holds enrolled agents, their per-agent auth token (stored only as a hash),
reported version/status, last heartbeat, remote config, a one-shot pending
command (upgrade / remove), and uploaded results. Health is derived from how
recently the agent was last seen.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import sqlite3
import threading
import time

# RBAC: higher rank = more privilege. viewer reads the fleet; admin manages it.
ROLES = {"viewer": 1, "admin": 2}


def rank(role: str) -> int:
    return ROLES.get(role, 0)


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _pw_hash(password: str, salt: bytes | None = None) -> tuple[str, str]:
    salt = salt or secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)
    return base64.b64encode(salt).decode(), base64.b64encode(dk).decode()


def _pw_verify(password: str, salt_b64: str, hash_b64: str) -> bool:
    salt = base64.b64decode(salt_b64)
    _, got = _pw_hash(password, salt)
    return hmac.compare_digest(got, hash_b64)


def database_path(default):
    import os
    dsn = os.environ.get("SENTINEL_DATABASE_URL")
    if dsn is not None and not dsn.startswith(("postgresql://", "postgres://")):
        raise ValueError("SENTINEL_DATABASE_URL requires a PostgreSQL URL")
    return dsn or default


class Store:
    def __init__(self, path: str = ":memory:", stale_after: float = 90.0, offline_after: float = 300.0):
        self.stale_after = stale_after
        self.offline_after = offline_after
        self._lock = threading.RLock()  # reentrant: some ops call helpers that re-lock
        self.postgres = str(path).startswith(("postgresql://", "postgres://"))
        if self.postgres:
            from .postgres import connect
            self._db = connect(path)
        else:
            self._db = sqlite3.connect(path, check_same_thread=False, timeout=30)
            if str(path) != ":memory:":
                self._db.execute("PRAGMA journal_mode=WAL").fetchone()
            self._db.row_factory = sqlite3.Row
        schema = """
            CREATE TABLE IF NOT EXISTS agents (
              id TEXT PRIMARY KEY, name TEXT, token_hash TEXT,
              version TEXT, status TEXT, config TEXT, pending TEXT,
              last_seen REAL, enrolled_at REAL, removed INTEGER DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS results (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              agent_id TEXT, ts REAL, payload TEXT
            );
            CREATE INDEX IF NOT EXISTS results_agent_id ON results(agent_id, id);
            CREATE TABLE IF NOT EXISTS workload_captures (
              result_id INTEGER PRIMARY KEY REFERENCES results(id), raw TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS capture_keys (
              agent TEXT, sha TEXT, result_id INTEGER NOT NULL REFERENCES results(id) ON DELETE CASCADE,
              PRIMARY KEY(agent,sha)
            );
            CREATE TABLE IF NOT EXISTS workers (
              id TEXT PRIMARY KEY, seen REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS users (
              username TEXT PRIMARY KEY, salt TEXT, pw_hash TEXT, role TEXT, created_at REAL,
              mfa_secret TEXT, mfa_enabled INTEGER DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS sessions (
              token_hash TEXT PRIMARY KEY, username TEXT, role TEXT, expires REAL
            );
            CREATE TABLE IF NOT EXISTS audit (
              id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, actor TEXT, action TEXT, target TEXT
            );
            CREATE TABLE IF NOT EXISTS api_keys (
              id TEXT PRIMARY KEY, key_hash TEXT, name TEXT, role TEXT, owner TEXT,
              created_at REAL, last_used REAL
            );
            CREATE TABLE IF NOT EXISTS evidence (
              id INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT, kind TEXT, key TEXT,
              data TEXT, source TEXT, ts REAL,
              UNIQUE(case_id, kind, key)
            );
            CREATE INDEX IF NOT EXISTS evidence_search ON evidence(kind, key);
            CREATE TABLE IF NOT EXISTS notes (
              id INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT, author TEXT,
              ts REAL, body TEXT, evidence_id INTEGER
            );
            CREATE TABLE IF NOT EXISTS reports (
              id TEXT PRIMARY KEY, owner TEXT, name TEXT, mode TEXT,
              ts REAL, findings INTEGER, payload TEXT
            );
            CREATE INDEX IF NOT EXISTS reports_owner_ts ON reports(owner, ts DESC);
            CREATE TABLE IF NOT EXISTS advisory_snapshots (
              id TEXT PRIMARY KEY, started REAL NOT NULL, payload TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS snapshot_time ON advisory_snapshots(started,id);
            CREATE TABLE IF NOT EXISTS analysis_jobs (
              id TEXT PRIMARY KEY, owner TEXT NOT NULL, agent TEXT NOT NULL, capture INTEGER NOT NULL,
              status TEXT NOT NULL, created REAL NOT NULL, lease REAL, claim TEXT, report_id TEXT
            );
            CREATE INDEX IF NOT EXISTS jobs_status ON analysis_jobs(status, created);
            """
        if self.postgres:
            self._db.initialize(schema)
            return
        self._db.executescript(schema + """
            CREATE TRIGGER IF NOT EXISTS reports_immutable BEFORE UPDATE ON reports
            BEGIN SELECT RAISE(ABORT, 'saved reports cannot be updated'); END;
        """)
        # Older reports stay immutable. A missing count distinguishes them from empty inventories.
        for ddl in (
            "ALTER TABLE analysis_jobs ADD COLUMN feed_id TEXT",
            "ALTER TABLE reports ADD COLUMN components INTEGER",
            "ALTER TABLE users ADD COLUMN mfa_secret TEXT",
            "ALTER TABLE users ADD COLUMN mfa_enabled INTEGER DEFAULT 0",
        ):
            try:
                self._db.execute(ddl)
            except sqlite3.OperationalError:
                pass
        self._db.commit()

    def transaction(self):
        return self._db.transaction() if self.postgres else self._db

    def insert_id(self, sql, params):
        if self.postgres:
            return self._db.execute(sql + " RETURNING id", params).fetchone()["id"]
        return self._db.execute(sql, params).lastrowid

    # ---- users & RBAC ----
    def create_user(self, username: str, password: str, role: str = "viewer") -> None:
        if role not in ROLES:
            raise ValueError(f"unknown role: {role}")
        if not username or not password:
            raise ValueError("username and password are required")
        salt, pw = _pw_hash(password)
        with self._lock:
            try:
                self._db.execute(
                    "INSERT INTO users (username,salt,pw_hash,role,created_at) VALUES (?,?,?,?,?)",
                    (username, salt, pw, role, time.time()),
                )
                self._db.commit()
            except sqlite3.IntegrityError:
                raise ValueError("user already exists")

    def verify_user(self, username: str, password: str) -> str | None:
        with self._lock:
            row = self._db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if row and _pw_verify(password, row["salt"], row["pw_hash"]):
            return row["role"]
        return None

    def set_password(self, username: str, password: str) -> bool:
        salt, pw = _pw_hash(password)
        with self._lock:
            cur = self._db.execute("UPDATE users SET salt=?, pw_hash=? WHERE username=?", (salt, pw, username))
            self._db.commit()
            return cur.rowcount > 0

    def delete_user(self, username: str) -> bool:
        with self._lock, self.transaction():
            cur = self._db.execute("DELETE FROM users WHERE username=?", (username,))
            if cur.rowcount:
                self._db.execute("DELETE FROM analysis_jobs WHERE owner=?", (username,))
                self._db.execute("DELETE FROM reports WHERE owner=?", (username,))
                self._db.execute("DELETE FROM api_keys WHERE owner=?", (username,))
            self._db.execute("DELETE FROM sessions WHERE username=?", (username,))
            return cur.rowcount > 0

    def list_users(self) -> list[dict]:
        with self._lock:
            rows = self._db.execute("SELECT username, role, created_at FROM users ORDER BY username").fetchall()
        return [dict(r) for r in rows]

    def create_session(self, username: str, role: str, ttl: float = 28800.0) -> str:
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._db.execute(
                "INSERT INTO sessions (token_hash,username,role,expires) VALUES (?,?,?,?)",
                (_hash(token), username, role, time.time() + ttl),
            )
            self._db.commit()
        return token

    def resolve_session(self, token: str) -> dict | None:
        with self._lock:
            row = self._db.execute("SELECT * FROM sessions WHERE token_hash=?", (_hash(token),)).fetchone()
            if not row:
                return None
            if row["expires"] < time.time():
                self._db.execute("DELETE FROM sessions WHERE token_hash=?", (_hash(token),))
                self._db.commit()
                return None
            return {"username": row["username"], "role": row["role"]}

    def refresh_session(self, token: str, ttl: float = 28800.0) -> str | None:
        """Rotate a valid session: issue a new token, invalidate the old one."""
        s = self.resolve_session(token)
        if not s:
            return None
        with self._lock:
            self._db.execute("DELETE FROM sessions WHERE token_hash=?", (_hash(token),))
            self._db.commit()
        return self.create_session(s["username"], s["role"], ttl)

    def audit(self, actor: str, action: str, target: str = "") -> None:
        with self._lock:
            self._db.execute(
                "INSERT INTO audit (ts,actor,action,target) VALUES (?,?,?,?)",
                (time.time(), actor, action, target),
            )
            self._db.commit()

    def list_audit(self, limit: int = 50) -> list[dict]:
        with self._lock:
            rows = self._db.execute("SELECT ts,actor,action,target FROM audit ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    # ---- MFA (TOTP) ----
    def get_user(self, username: str) -> dict | None:
        with self._lock:
            row = self._db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        return dict(row) if row else None

    def set_mfa_secret(self, username: str, secret: str) -> bool:
        with self._lock:
            cur = self._db.execute(
                "UPDATE users SET mfa_secret=?, mfa_enabled=0 WHERE username=?", (secret, username)
            )
            self._db.commit()
            return cur.rowcount > 0

    def enable_mfa(self, username: str) -> bool:
        with self._lock:
            cur = self._db.execute(
                "UPDATE users SET mfa_enabled=1 WHERE username=? AND mfa_secret IS NOT NULL", (username,)
            )
            self._db.commit()
            return cur.rowcount > 0

    def disable_mfa(self, username: str) -> None:
        with self._lock:
            self._db.execute("UPDATE users SET mfa_enabled=0, mfa_secret=NULL WHERE username=?", (username,))
            self._db.commit()

    def mfa_enabled(self, username: str) -> bool:
        u = self.get_user(username)
        return bool(u and u.get("mfa_enabled"))

    # ---- API keys ----
    def create_api_key(self, owner: str, name: str, role: str = "viewer") -> tuple[str, str]:
        if role not in ROLES:
            raise ValueError(f"unknown role: {role}")
        kid = secrets.token_hex(6)
        key = f"{kid}.{secrets.token_urlsafe(32)}"
        with self._lock:
            self._db.execute(
                "INSERT INTO api_keys (id,key_hash,name,role,owner,created_at,last_used) VALUES (?,?,?,?,?,?,?)",
                (kid, _hash(key), name, role, owner, time.time(), None),
            )
            self._db.commit()
        return kid, key

    def resolve_api_key(self, key: str) -> dict | None:
        with self._lock:
            row = self._db.execute("SELECT * FROM api_keys WHERE key_hash=?", (_hash(key),)).fetchone()
            if not row:
                return None
            self._db.execute("UPDATE api_keys SET last_used=? WHERE id=?", (time.time(), row["id"]))
            self._db.commit()
            return {"username": row["owner"], "role": row["role"], "api_key": row["id"]}

    def list_api_keys(self) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT id,name,role,owner,created_at,last_used FROM api_keys ORDER BY created_at"
            ).fetchall()
        return [dict(r) for r in rows]

    def delete_api_key(self, kid: str) -> bool:
        with self._lock:
            cur = self._db.execute("DELETE FROM api_keys WHERE id=?", (kid,))
            self._db.commit()
            return cur.rowcount > 0

    # ---- enrollment & auth ----
    def enroll(self, name: str, version: str) -> tuple[str, str]:
        agent_id = secrets.token_hex(8)
        token = secrets.token_urlsafe(32)
        now = time.time()
        with self._lock:
            self._db.execute(
                "INSERT INTO agents (id,name,token_hash,version,status,config,pending,last_seen,enrolled_at)"
                " VALUES (?,?,?,?,?,?,?,?,?)",
                (agent_id, name, _hash(token), version, "enrolled", "{}", None, now, now),
            )
            self._db.commit()
        return agent_id, token

    def authenticate(self, agent_id: str, token: str) -> bool:
        row = self._get(agent_id)
        if not row or row["removed"]:
            return False
        return hmac.compare_digest(row["token_hash"], _hash(token))

    # ---- agent operations ----
    def heartbeat(self, agent_id: str, version: str, status: str) -> dict:
        """Record a heartbeat; return the agent's config and any one-shot command."""
        with self._lock, self.transaction():
            if self.postgres:
                row = self._db.execute("SELECT * FROM agents WHERE id=? FOR UPDATE", (agent_id,)).fetchone()
            else:
                row = self._get(agent_id)
            if not row:
                raise KeyError(agent_id)
            command = json.loads(row["pending"]) if row["pending"] else None
            self._db.execute(
                "UPDATE agents SET version=?, status=?, last_seen=?, pending=NULL WHERE id=?",
                (version, status, time.time(), agent_id),
            )
            return {"config": json.loads(row["config"] or "{}"), "command": command}

    def add_result(self, agent_id: str, payload: dict) -> int:
        payload = dict(payload)
        raw = payload.pop("capture_json", None)
        with self._lock, self.transaction():
            if raw is not None:
                from sentinel_agent.evidence import digest
                checksum = digest(raw.encode())
                if self.postgres:
                    self._db.execute("SELECT id FROM agents WHERE id=? FOR UPDATE", (agent_id,))
                else:
                    self._db.execute("BEGIN IMMEDIATE")
                prior = self._db.execute("SELECT result_id FROM capture_keys WHERE agent=? AND sha=?",
                                         (agent_id, checksum)).fetchone()
                if prior:
                    return prior["result_id"]
            row = self.insert_id(
                "INSERT INTO results (agent_id, ts, payload) VALUES (?,?,?)",
                (agent_id, time.time(), json.dumps(payload)),
            )
            if raw is not None:
                self._db.execute("INSERT INTO workload_captures (result_id, raw) VALUES (?, ?)", (row, raw))
                self._db.execute("INSERT INTO capture_keys (agent,sha,result_id) VALUES (?,?,?)",
                                 (agent_id, checksum, row))
            for module in payload.get("loaded", []) or []:
                self._index(agent_id, "library", str(module), {}, agent_id)
            return row

    # ---- incident investigation: evidence index + notes ----
    def add_evidence(self, case_id: str, kind: str, key: str, data: dict, source: str = "") -> None:
        with self._lock:
            self._index(case_id, kind, key, data, source)
            self._db.commit()

    def _index(self, case_id, kind, key, data, source):
        self._db.execute(
            "INSERT INTO evidence (case_id,kind,key,data,source,ts) VALUES (?,?,?,?,?,?) ON CONFLICT DO NOTHING",
            (case_id, kind, key, json.dumps(data), source, time.time()),
        )

    def add_evidence_batch(self, case_id: str, items: list[dict], source: str = "") -> int:
        for it in items:
            self.add_evidence(case_id, it.get("kind", "note"), it.get("key", ""), it.get("data", {}), source)
        return len(items)

    def search_evidence(self, q: str, kind: str | None = None, case: str | None = None, limit: int = 50) -> list[dict]:
        sql = "SELECT id,case_id,kind,key,data,source,ts FROM evidence WHERE (key LIKE ? OR data LIKE ?)"
        args: list = [f"%{q}%", f"%{q}%"]
        if kind:
            sql += " AND kind=?"
            args.append(kind)
        if case:
            sql += " AND case_id=?"
            args.append(case)
        sql += " ORDER BY ts DESC LIMIT ?"
        args.append(limit)
        with self._lock:
            rows = self._db.execute(sql, args).fetchall()
        return [{**dict(r), "data": json.loads(r["data"] or "{}")} for r in rows]

    def add_note(self, case_id: str, author: str, body: str, evidence_id: int | None = None) -> int:
        with self._lock:
            cur = self.insert_id(
                "INSERT INTO notes (case_id,author,ts,body,evidence_id) VALUES (?,?,?,?,?)",
                (case_id, author, time.time(), body, evidence_id),
            )
            self._db.commit()
            return cur

    def list_notes(self, case_id: str, limit: int = 100) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT id,case_id,author,ts,body,evidence_id FROM notes WHERE case_id=? ORDER BY id DESC LIMIT ?",
                (case_id, limit),
            ).fetchall()
        return [dict(r) for r in rows]

    def export_case(self, case_id: str) -> dict:
        with self._lock:
            ev = self._db.execute(
                "SELECT id,kind,key,data,source,ts FROM evidence WHERE case_id=? ORDER BY ts", (case_id,)
            ).fetchall()
        return {
            "case": case_id,
            "evidence": [{**dict(r), "data": json.loads(r["data"] or "{}")} for r in ev],
            "notes": self.list_notes(case_id, limit=10000),
        }

    # ---- saved analysis reports (per-user history) ----
    def save_report(self, owner: str, name: str, result: dict, *, claim=None) -> str:
        rid = secrets.token_hex(8)
        with self._lock, self.transaction():
            if claim:
                updated = self._db.execute(
                    "UPDATE analysis_jobs SET status='complete',report_id=? WHERE owner=? AND claim=? AND status='running'",
                    (rid, owner, claim))
                if not updated.rowcount:
                    raise ValueError("Expired analysis lease")
            self._db.execute(
                "INSERT INTO reports (id,owner,name,mode,ts,findings,components,payload) VALUES (?,?,?,?,?,?,?,?)",
                (rid, owner, name or "capture", result.get("mode", ""), time.time(),
                 len(result.get("findings") or []), len(result.get("inventory") or []), json.dumps(result)),
            )
        return rid

    def list_reports(self, owner: str) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT id,name,mode,ts,findings,components FROM reports WHERE owner=? ORDER BY ts DESC, "
                + ("id DESC" if self.postgres else "rowid DESC"),
                (owner,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_report(self, owner: str, rid: str) -> dict | None:
        """Owner-scoped: a user can only load their own reports."""
        with self._lock:
            row = self._db.execute(
                "SELECT payload FROM reports WHERE id=? AND owner=?", (rid, owner)
            ).fetchone()
        return {**json.loads(row["payload"]), "id": rid} if row else None

    def delete_report(self, owner: str, rid: str) -> bool:
        with self._lock:
            cur = self._db.execute("DELETE FROM reports WHERE id=? AND owner=?", (rid, owner))
            self._db.commit()
            return cur.rowcount > 0

    # ---- admin operations ----
    def set_config(self, agent_id: str, config: dict) -> None:
        self._update(agent_id, "config", json.dumps(config))

    def queue_upgrade(self, agent_id: str, version: str) -> None:
        self._update(agent_id, "pending", json.dumps({"action": "upgrade", "version": version}))

    def remove(self, agent_id: str) -> None:
        with self._lock:
            self._db.execute(
                "UPDATE agents SET removed=1, pending=? WHERE id=?",
                (json.dumps({"action": "remove"}), agent_id),
            )
            self._db.commit()

    def list_agents(self) -> list[dict]:
        with self._lock:
            rows = self._db.execute("SELECT * FROM agents ORDER BY enrolled_at").fetchall()
        return [self._public(r) for r in rows]

    def get_agent(self, agent_id: str) -> dict | None:
        row = self._get(agent_id)
        return self._public(row) if row else None

    def get_results(self, agent_id: str, limit: int = 20, *, summary=False) -> list[dict]:
        column = "NULL" if summary else "c.raw"
        with self._lock:
            rows = self._db.execute(
                f"SELECT r.ts, r.payload, c.result_id, {column} AS raw FROM results r "
                "LEFT JOIN workload_captures c ON c.result_id=r.id WHERE r.agent_id=? ORDER BY r.id DESC LIMIT ?",
                (agent_id, limit),
            ).fetchall()
        results = []
        for row in rows:
            payload = json.loads(row["payload"])
            if summary:
                payload.pop("snapshot", None)
            elif row["raw"] is not None:
                payload["snapshot"] = json.loads(row["raw"])
            results.append({"ts": row["ts"], "payload": payload, "capture_id": row["result_id"]})
        return results

    def capture_receipt(self, agent_id, result_id):
        with self._lock:
            row = self._db.execute("SELECT payload FROM results WHERE agent_id=? AND id=?",
                                   (agent_id, result_id)).fetchone()
        return json.loads(row["payload"]).get("collector_receipt") if row else None

    def get_capture(self, agent_id, result_id):
        with self._lock:
            row = self._db.execute("SELECT c.raw FROM workload_captures c JOIN results r ON c.result_id=r.id "
                                   "WHERE r.agent_id=? AND r.id=?", (agent_id, result_id)).fetchone()
        return row["raw"] if row else None

    # ---- helpers ----
    def health(self, last_seen: float | None, now: float | None = None) -> str:
        if last_seen is None:
            return "pending"
        dt = (now or time.time()) - last_seen
        if dt < self.stale_after:
            return "healthy"
        if dt < self.offline_after:
            return "stale"
        return "offline"

    def _get(self, agent_id: str) -> sqlite3.Row | None:
        with self._lock:
            return self._db.execute("SELECT * FROM agents WHERE id=?", (agent_id,)).fetchone()

    def _update(self, agent_id: str, column: str, value: str) -> None:
        with self._lock:
            self._db.execute(f"UPDATE agents SET {column}=? WHERE id=?", (value, agent_id))
            self._db.commit()

    def _public(self, r: sqlite3.Row) -> dict:
        return {
            "id": r["id"],
            "name": r["name"],
            "version": r["version"],
            "status": r["status"],
            "health": self.health(r["last_seen"]),
            "last_seen": r["last_seen"],
            "config": json.loads(r["config"] or "{}"),
            "removed": bool(r["removed"]),
        }
