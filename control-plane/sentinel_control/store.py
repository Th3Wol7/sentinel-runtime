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


class Store:
    def __init__(self, path: str = ":memory:", stale_after: float = 90.0, offline_after: float = 300.0):
        self.stale_after = stale_after
        self.offline_after = offline_after
        self._lock = threading.RLock()  # reentrant: some ops call helpers that re-lock
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.executescript(
            """
            CREATE TABLE IF NOT EXISTS agents (
              id TEXT PRIMARY KEY, name TEXT, token_hash TEXT,
              version TEXT, status TEXT, config TEXT, pending TEXT,
              last_seen REAL, enrolled_at REAL, removed INTEGER DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS results (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              agent_id TEXT, ts REAL, payload TEXT
            );
            CREATE TABLE IF NOT EXISTS users (
              username TEXT PRIMARY KEY, salt TEXT, pw_hash TEXT, role TEXT, created_at REAL
            );
            CREATE TABLE IF NOT EXISTS sessions (
              token_hash TEXT PRIMARY KEY, username TEXT, role TEXT, expires REAL
            );
            CREATE TABLE IF NOT EXISTS audit (
              id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, actor TEXT, action TEXT, target TEXT
            );
            """
        )
        self._db.commit()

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
        with self._lock:
            cur = self._db.execute("DELETE FROM users WHERE username=?", (username,))
            self._db.execute("DELETE FROM sessions WHERE username=?", (username,))
            self._db.commit()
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
        with self._lock:
            row = self._get(agent_id)
            if not row:
                raise KeyError(agent_id)
            command = json.loads(row["pending"]) if row["pending"] else None
            self._db.execute(
                "UPDATE agents SET version=?, status=?, last_seen=?, pending=NULL WHERE id=?",
                (version, status, time.time(), agent_id),
            )
            self._db.commit()
            return {"config": json.loads(row["config"] or "{}"), "command": command}

    def add_result(self, agent_id: str, payload: dict) -> None:
        with self._lock:
            self._db.execute(
                "INSERT INTO results (agent_id, ts, payload) VALUES (?,?,?)",
                (agent_id, time.time(), json.dumps(payload)),
            )
            self._db.commit()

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

    def get_results(self, agent_id: str, limit: int = 20) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT ts, payload FROM results WHERE agent_id=? ORDER BY id DESC LIMIT ?",
                (agent_id, limit),
            ).fetchall()
        return [{"ts": r["ts"], "payload": json.loads(r["payload"])} for r in rows]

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
