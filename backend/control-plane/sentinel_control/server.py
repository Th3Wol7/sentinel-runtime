"""Control-plane HTTP API (stdlib http.server).

Authn (any of):
  - username + password  -> session token (local accounts, with optional TOTP MFA)
  - username + password  -> session token (LDAP / Active Directory, if configured)
  - OIDC / OAuth access token (validated via the provider's userinfo endpoint)
  - API key (long-lived, for scripts)
  - the bootstrap admin token (break-glass, always admin)
  - agents use their per-agent enroll token

Authz: RBAC with roles viewer < admin. Every admin mutation is audited.

Transport is plain HTTP by default; pass a TLS cert/key for HTTPS. Secrets go
over the wire, so terminate TLS in any real deployment.
"""
from __future__ import annotations

import hmac
import json
import re
import ssl
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import ldapauth, oidc, totp
from .ratelimit import LoginLimiter
from .store import Store, rank

_AGENT_ID = r"(?P<id>[0-9a-f]{16})"
_USER = r"(?P<name>[A-Za-z0-9._@-]+)"
_KEY_ID = r"(?P<kid>[0-9a-f]{12})"


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    # server attributes (set in make_server)
    store: Store
    admin_token: str
    enroll_token: str
    allowed_origins: object
    auth: dict  # external auth config (oidc / ldap)
    limiter: LoginLimiter  # login brute-force throttle

    def log_message(self, *args):
        pass

    def _cors(self) -> dict:
        origin = self.headers.get("Origin")
        if self.allowed_origins == "*":
            return {"Access-Control-Allow-Origin": "*"}
        if origin and origin in self.allowed_origins:
            return {"Access-Control-Allow-Origin": origin, "Vary": "Origin"}
        return {}

    def do_OPTIONS(self):
        self.send_response(204)
        for k, v in self._cors().items():
            self.send_header(k, v)
        self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length", 0))
        if not length:
            return {}
        return json.loads(self.rfile.read(length) or b"{}")

    def _send(self, code: int, payload: dict, extra_headers: dict | None = None) -> None:
        data = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, str(v))
        for k, v in self._cors().items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _bearer(self) -> str | None:
        auth = self.headers.get("Authorization", "")
        return auth[7:] if auth.startswith("Bearer ") else None

    # ---- authn / authz ----
    def _principal(self) -> dict | None:
        tok = self._bearer()
        if not tok:
            return None
        if hmac.compare_digest(tok, self.admin_token):
            return {"username": "root", "role": "admin"}
        session = self.store.resolve_session(tok)
        if session:
            return session
        key = self.store.resolve_api_key(tok)
        if key:
            return {"username": key["username"], "role": key["role"]}
        cfg = self.auth
        if cfg.get("oidc_userinfo"):
            claims = oidc.validate(tok, cfg["oidc_userinfo"])
            if claims:
                return {
                    "username": oidc.principal(claims, cfg.get("oidc_email_claim", "email")),
                    "role": oidc.role_for(claims, cfg.get("oidc_admin_group"), cfg.get("oidc_groups_claim", "groups")),
                }
        return None

    def _auth(self, min_role: str) -> dict | None:
        p = self._principal()
        if not p:
            self._send(401, {"error": "authentication required"})
            return None
        if rank(p["role"]) < rank(min_role):
            self._send(403, {"error": f"{min_role} role required"})
            return None
        return p

    def _login(self) -> None:
        # Brute-force throttle, keyed by source IP and checked before any
        # (expensive, timing-revealing) credential verification.
        source = self.client_address[0]
        if self.limiter.blocked(source):
            return self._send(429, {"error": "too many sign-in attempts; try again later"},
                              extra_headers={"Retry-After": self.limiter.retry_after(source)})

        body = self._body()
        username = body.get("username", "")
        password = body.get("password", "")
        role = self.store.verify_user(username, password)
        local = role is not None
        if role is None and self.auth.get("ldap_url") and password:
            if ldapauth.authenticate(
                username, password,
                url=self.auth["ldap_url"], user_dn=self.auth["ldap_user_dn"],
                allow_insecure=bool(self.auth.get("ldap_allow_insecure")),
            ):
                role = self.auth.get("ldap_role", "viewer")
        if not role:
            self.limiter.record_failure(source)
            return self._send(401, {"error": "invalid username or password"})
        if local and self.store.mfa_enabled(username):
            code = body.get("code")
            if not code:
                return self._send(401, {"error": "a verification code is required", "mfa_required": True})
            if not totp.verify(self.store.get_user(username)["mfa_secret"], code):
                self.limiter.record_failure(source)  # a wrong code is a failed attempt
                return self._send(401, {"error": "invalid verification code", "mfa_required": True})
        self.limiter.reset(source)  # clean slate on success
        token = self.store.create_session(username, role)
        self.store.audit(username, "login", role)  # feeds the incident timeline
        return self._send(200, {"token": token, "username": username, "role": role})

    # ---- routing ----
    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path, qs = parsed.path, urllib.parse.parse_qs(parsed.query)

        if path == "/healthz":
            return self._send(200, {"ok": True})
        # ---- incident investigation (viewer+) ----
        if path == "/v1/search":
            if not self._auth("viewer"):
                return
            results = self.store.search_evidence(
                qs.get("q", [""])[0], qs.get("kind", [None])[0], qs.get("case", [None])[0]
            )
            return self._send(200, {"results": results})
        if path == "/v1/notes":
            if not self._auth("viewer"):
                return
            return self._send(200, {"notes": self.store.list_notes(qs.get("case", [""])[0])})
        m = re.fullmatch(r"/v1/cases/(?P<case>[\w.\-]+)/export", path)
        if m:
            if not self._auth("viewer"):
                return
            return self._send(200, self.store.export_case(m["case"]))

        if self.path == "/v1/agents":
            if not self._auth("viewer"):
                return
            return self._send(200, {"agents": self.store.list_agents()})
        if self.path == "/v1/users":
            if not self._auth("admin"):
                return
            return self._send(200, {"users": self.store.list_users()})
        if self.path == "/v1/apikeys":
            if not self._auth("admin"):
                return
            return self._send(200, {"api_keys": self.store.list_api_keys()})
        if self.path == "/v1/audit":
            if not self._auth("admin"):
                return
            return self._send(200, {"audit": self.store.list_audit()})
        m = re.fullmatch(rf"/v1/agents/{_AGENT_ID}", self.path)
        if m:
            if not self._auth("viewer"):
                return
            agent = self.store.get_agent(m["id"])
            if not agent:
                return self._send(404, {"error": "unknown agent"})
            return self._send(200, {"agent": agent, "results": self.store.get_results(m["id"])})
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path == "/v1/login":
            return self._login()

        if self.path == "/v1/mfa/setup":
            p = self._auth("viewer")
            if not p:
                return
            if not self.store.get_user(p["username"]):
                return self._send(400, {"error": "MFA is only available for local accounts"})
            secret = totp.generate_secret()
            self.store.set_mfa_secret(p["username"], secret)
            return self._send(200, {"secret": secret, "otpauth_uri": totp.provisioning_uri(secret, p["username"])})

        if self.path in ("/v1/mfa/enable", "/v1/mfa/disable"):
            p = self._auth("viewer")
            if not p:
                return
            u = self.store.get_user(p["username"])
            enabling = self.path.endswith("enable")
            if enabling and not (u and u.get("mfa_secret")):
                return self._send(400, {"error": "run MFA setup first"})
            if not enabling and not self.store.mfa_enabled(p["username"]):
                return self._send(400, {"error": "MFA is not enabled"})
            if not totp.verify(u["mfa_secret"], self._body().get("code", "")):
                return self._send(400, {"error": "invalid verification code"})
            self.store.enable_mfa(p["username"]) if enabling else self.store.disable_mfa(p["username"])
            self.store.audit(p["username"], "enable_mfa" if enabling else "disable_mfa", p["username"])
            return self._send(200, {"ok": True})

        if self.path == "/v1/refresh":
            new = self.store.refresh_session(self._bearer() or "")
            if not new:
                return self._send(401, {"error": "no active session to refresh"})
            return self._send(200, {"token": new})

        if self.path == "/v1/assist":
            p = self._auth("viewer")
            if not p:
                return
            import os

            if not os.environ.get("SENTINEL_AI_API_KEY") and os.environ.get("SENTINEL_AI_PROVIDER") != "local":
                return self._send(503, {"error": "AI assistant is not configured on the server"})
            b = self._body()
            question = b.get("question", "")
            if b.get("case"):
                bundle = self.store.export_case(b["case"])
                evidence = bundle["evidence"] + bundle["notes"]
            else:
                evidence = self.store.search_evidence(question, limit=50)
            try:
                from sentinel_assistant import assistant, providers

                result = assistant.answer(question, evidence, providers.config_from_env())
            except Exception as e:  # noqa: BLE001 — surface provider/config errors to the operator
                return self._send(502, {"error": f"assistant error: {e}"})
            self.store.audit(p["username"], "assist", question[:60])
            return self._send(200, result)

        # ---- incident investigation ----
        if self.path == "/v1/evidence":
            p = self._auth("admin")
            if not p:
                return
            b = self._body()
            self.store.add_evidence(b.get("case", "default"), b.get("kind", "note"), b.get("key", ""), b.get("data", {}), b.get("source", p["username"]))
            return self._send(201, {"ok": True})
        if self.path == "/v1/evidence/batch":
            p = self._auth("admin")
            if not p:
                return
            b = self._body()
            n = self.store.add_evidence_batch(b.get("case", "default"), b.get("items", []), b.get("source", p["username"]))
            self.store.audit(p["username"], "ingest_evidence", f"{n} items -> {b.get('case', 'default')}")
            return self._send(201, {"ingested": n})
        if self.path == "/v1/notes":
            p = self._auth("viewer")  # any signed-in investigator can annotate
            if not p:
                return
            b = self._body()
            nid = self.store.add_note(b.get("case", "default"), p["username"], b.get("body", ""), b.get("evidence_id"))
            self.store.audit(p["username"], "add_note", b.get("case", "default"))
            return self._send(201, {"id": nid})

        if self.path == "/v1/enroll":
            if not hmac.compare_digest(self.headers.get("X-Enroll-Token", ""), self.enroll_token):
                return self._send(403, {"error": "invalid enroll token"})
            body = self._body()
            agent_id, token = self.store.enroll(body.get("name", "unnamed"), body.get("version", "unknown"))
            return self._send(201, {"agent_id": agent_id, "token": token})

        if self.path == "/v1/users":
            p = self._auth("admin")
            if not p:
                return
            body = self._body()
            try:
                self.store.create_user(body.get("username", ""), body.get("password", ""), body.get("role", "viewer"))
            except ValueError as e:
                return self._send(400, {"error": str(e)})
            self.store.audit(p["username"], "create_user", body.get("username", ""))
            return self._send(201, {"ok": True})

        if self.path == "/v1/apikeys":
            p = self._auth("admin")
            if not p:
                return
            body = self._body()
            try:
                kid, key = self.store.create_api_key(p["username"], body.get("name", "key"), body.get("role", "viewer"))
            except ValueError as e:
                return self._send(400, {"error": str(e)})
            self.store.audit(p["username"], "create_api_key", kid)
            return self._send(201, {"id": kid, "key": key})  # shown once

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
            p = self._auth("admin")
            if not p:
                return
            self.store.queue_upgrade(m["id"], self._body().get("version", ""))
            self.store.audit(p["username"], "upgrade_agent", m["id"])
            return self._send(200, {"ok": True})

        return self._send(404, {"error": "not found"})

    def do_PUT(self):
        m = re.fullmatch(rf"/v1/agents/{_AGENT_ID}/config", self.path)
        if m:
            p = self._auth("admin")
            if not p:
                return
            self.store.set_config(m["id"], self._body().get("config", {}))
            self.store.audit(p["username"], "set_config", m["id"])
            return self._send(200, {"ok": True})
        m = re.fullmatch(rf"/v1/users/{_USER}/password", self.path)
        if m:
            p = self._auth("admin")
            if not p:
                return
            if not self.store.set_password(m["name"], self._body().get("password", "")):
                return self._send(404, {"error": "unknown user"})
            self.store.audit(p["username"], "set_password", m["name"])
            return self._send(200, {"ok": True})
        return self._send(404, {"error": "not found"})

    def do_DELETE(self):
        m = re.fullmatch(rf"/v1/agents/{_AGENT_ID}", self.path)
        if m:
            p = self._auth("admin")
            if not p:
                return
            self.store.remove(m["id"])
            self.store.audit(p["username"], "remove_agent", m["id"])
            return self._send(200, {"ok": True})
        m = re.fullmatch(rf"/v1/apikeys/{_KEY_ID}", self.path)
        if m:
            p = self._auth("admin")
            if not p:
                return
            if not self.store.delete_api_key(m["kid"]):
                return self._send(404, {"error": "unknown api key"})
            self.store.audit(p["username"], "delete_api_key", m["kid"])
            return self._send(200, {"ok": True})
        m = re.fullmatch(rf"/v1/users/{_USER}", self.path)
        if m:
            p = self._auth("admin")
            if not p:
                return
            if not self.store.delete_user(m["name"]):
                return self._send(404, {"error": "unknown user"})
            self.store.audit(p["username"], "delete_user", m["name"])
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
    auth: dict | None = None,
    limiter: LoginLimiter | None = None,
) -> ThreadingHTTPServer:
    handler = type(
        "Handler",
        (_Handler,),
        {
            "store": store,
            "admin_token": admin_token,
            "enroll_token": enroll_token,
            "allowed_origins": allowed_origins,
            "auth": auth or {},
            "limiter": limiter or LoginLimiter(),
        },
    )
    httpd = ThreadingHTTPServer((host, port), handler)
    if tls_cert and tls_key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(tls_cert, tls_key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    return httpd
