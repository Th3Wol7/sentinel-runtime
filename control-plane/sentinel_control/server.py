"""Control-plane HTTP API (stdlib http.server).

Auth:
  - Enrollment presents the shared enroll token (header X-Enroll-Token).
  - Agent endpoints use the per-agent bearer token from enrollment.
  - Admin endpoints use the admin bearer token.

Transport is plain HTTP by default; pass a TLS cert/key to serve HTTPS. Tokens
are bearer secrets, so terminate TLS in any real deployment.
"""
from __future__ import annotations

import hmac
import json
import re
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .store import Store

_AGENT_ID = r"(?P<id>[0-9a-f]{16})"


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    # server attributes (set in make_server)
    store: Store
    admin_token: str
    enroll_token: str
    allowed_origins: object  # "*" or a set/list of origins

    def log_message(self, *args):  # quiet by default
        pass

    def _cors(self) -> dict:
        origin = self.headers.get("Origin")
        if self.allowed_origins == "*":
            return {"Access-Control-Allow-Origin": "*"}
        if origin and origin in self.allowed_origins:
            return {"Access-Control-Allow-Origin": origin, "Vary": "Origin"}
        return {}

    def do_OPTIONS(self):  # CORS preflight so a browser dashboard can call the API
        self.send_response(204)
        for k, v in self._cors().items():
            self.send_header(k, v)
        self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
        self.send_header("Content-Length", "0")
        self.end_headers()

    # ---- plumbing ----
    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length", 0))
        if not length:
            return {}
        return json.loads(self.rfile.read(length) or b"{}")

    def _send(self, code: int, payload: dict) -> None:
        data = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for k, v in self._cors().items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _bearer(self) -> str | None:
        auth = self.headers.get("Authorization", "")
        return auth[7:] if auth.startswith("Bearer ") else None

    def _is_admin(self) -> bool:
        tok = self._bearer()
        return bool(tok and hmac.compare_digest(tok, self.admin_token))

    # ---- routing ----
    def do_GET(self):
        if self.path == "/healthz":
            return self._send(200, {"ok": True})
        if self.path == "/v1/agents":
            if not self._is_admin():
                return self._send(401, {"error": "admin token required"})
            return self._send(200, {"agents": self.store.list_agents()})
        m = re.fullmatch(rf"/v1/agents/{_AGENT_ID}", self.path)
        if m:
            if not self._is_admin():
                return self._send(401, {"error": "admin token required"})
            agent = self.store.get_agent(m["id"])
            if not agent:
                return self._send(404, {"error": "unknown agent"})
            return self._send(200, {"agent": agent, "results": self.store.get_results(m["id"])})
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path == "/v1/enroll":
            if not hmac.compare_digest(self.headers.get("X-Enroll-Token", ""), self.enroll_token):
                return self._send(403, {"error": "invalid enroll token"})
            body = self._body()
            agent_id, token = self.store.enroll(body.get("name", "unnamed"), body.get("version", "unknown"))
            return self._send(201, {"agent_id": agent_id, "token": token})

        m = re.fullmatch(rf"/v1/agents/{_AGENT_ID}/(?P<action>heartbeat|results)", self.path)
        if m:
            if not self.store.authenticate(m["id"], self._bearer() or ""):
                return self._send(401, {"error": "invalid agent token"})
            body = self._body()
            if m["action"] == "heartbeat":
                return self._send(200, self.store.heartbeat(m["id"], body.get("version", "unknown"), body.get("status", "ok")))
            self.store.add_result(m["id"], body)
            return self._send(202, {"ok": True})

        m = re.fullmatch(rf"/v1/agents/{_AGENT_ID}/upgrade", self.path)
        if m:
            if not self._is_admin():
                return self._send(401, {"error": "admin token required"})
            self.store.queue_upgrade(m["id"], self._body().get("version", ""))
            return self._send(200, {"ok": True})

        return self._send(404, {"error": "not found"})

    def do_PUT(self):
        m = re.fullmatch(rf"/v1/agents/{_AGENT_ID}/config", self.path)
        if m:
            if not self._is_admin():
                return self._send(401, {"error": "admin token required"})
            self.store.set_config(m["id"], self._body().get("config", {}))
            return self._send(200, {"ok": True})
        return self._send(404, {"error": "not found"})

    def do_DELETE(self):
        m = re.fullmatch(rf"/v1/agents/{_AGENT_ID}", self.path)
        if m:
            if not self._is_admin():
                return self._send(401, {"error": "admin token required"})
            self.store.remove(m["id"])
            return self._send(200, {"ok": True})
        return self._send(404, {"error": "not found"})


def make_server(
    store: Store,
    admin_token: str,
    enroll_token: str,
    host: str = "127.0.0.1",
    port: int = 8787,
    tls_cert: str | None = None,
    tls_key: str | None = None,
    allowed_origins: object = (),
) -> ThreadingHTTPServer:
    handler = type(
        "Handler",
        (_Handler,),
        {"store": store, "admin_token": admin_token, "enroll_token": enroll_token, "allowed_origins": allowed_origins},
    )
    httpd = ThreadingHTTPServer((host, port), handler)
    if tls_cert and tls_key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(tls_cert, tls_key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    return httpd
