"""Control-plane HTTP API (Flask / WSGI).

Authn (any of):
  - username + password  -> session token (local accounts, with optional TOTP MFA)
  - username + password  -> session token (LDAP / Active Directory, if configured)
  - OIDC / OAuth access token (validated via the provider's userinfo endpoint)
  - API key (long-lived, for scripts)
  - the bootstrap admin token (break-glass, always admin)
  - agents use their per-agent enroll token

Authz: RBAC with roles viewer < admin. Every admin mutation is audited. Login is
brute-force throttled per source IP.

Transport is plain HTTP by default; pass a TLS cert/key for HTTPS. Secrets go
over the wire, so terminate TLS in any real deployment. `make_server` returns a
Werkzeug WSGI server (serve_forever / shutdown / server_address).
"""
from __future__ import annotations

import hmac
import json
import logging
import os
import threading
import ssl

from flask import Flask, jsonify, request

from sentinel_agent import fleet
from . import analyze, isolated, operations, sync, feeds, ldapauth, lifecycle, oidc, totp
from .ratelimit import LoginLimiter
from .store import Store, rank


class ApiError(Exception):
    """A handled error turned into a JSON response (code + {"error": ...})."""

    def __init__(self, code: int, error: str | None = None, headers: dict | None = None, **extra):
        super().__init__(error or "")
        self.code = code
        self.payload = ({"error": error} if error is not None else {}) | extra
        self.headers = headers or {}


def create_app(
    store: Store,
    admin_token: str,
    enroll_token: str,
    allowed_origins: object = (),
    auth: dict | None = None,
    limiter: LoginLimiter | None = None,
    dashboard_dir: str | None = None,
) -> Flask:
    auth = auth or {}
    limiter = limiter or LoginLimiter()
    app = Flask(__name__)
    production = os.getenv("SENTINEL_PRODUCTION") == "1"
    app.config["MAX_CONTENT_LENGTH"] = isolated.MAX_UPLOAD
    slots = threading.BoundedSemaphore(2)

    @app.errorhandler(413)
    def too_large(error):
        return jsonify(error="Request exceeds upload limit"), 413

    # ---- helpers ----
    def body() -> dict:
        data = request.get_data(cache=True)
        if not data:
            return {}
        try:
            value = json.loads(data)
        except ValueError:
            return {}
        if not isinstance(value, dict):
            raise ApiError(400, "Expected a JSON object")
        return value

    def bearer() -> str | None:
        a = request.headers.get("Authorization", "")
        return a[7:] if a.startswith("Bearer ") else None

    def principal() -> dict | None:
        tok = bearer()
        if not tok:
            return None
        if hmac.compare_digest(tok, admin_token):
            return {"username": "root", "role": "admin"}
        session = store.resolve_session(tok)
        if session:
            return session
        key = store.resolve_api_key(tok)
        if key:
            return {"username": key["username"], "role": key["role"]}
        if auth.get("oidc_userinfo"):
            claims = oidc.validate(tok, auth["oidc_userinfo"])
            if claims:
                return oidc.identity(claims, auth)
        return None

    def require(min_role: str) -> dict:
        p = principal()
        if not p:
            raise ApiError(401, "authentication required")
        if production and request.url_rule and request.url_rule.rule.startswith(
                ("/v1/agents", "/v1/search", "/v1/notes", "/v1/cases", "/v1/assist")):
            min_role = "admin"
        if rank(p["role"]) < rank(min_role):
            raise ApiError(403, f"{min_role} role required")
        return p

    # ---- cross-cutting: errors + CORS ----
    @app.errorhandler(ApiError)
    def _api_error(e: ApiError):
        resp = jsonify(e.payload)
        resp.status_code = e.code
        for k, v in e.headers.items():
            resp.headers[k] = str(v)
        return resp

    @app.errorhandler(404)
    @app.errorhandler(405)  # preserve the old behavior: unknown route/method -> 404 JSON
    def _not_found(_e):
        return jsonify({"error": "not found"}), 404

    @app.before_request
    def _preflight():
        if request.method == "OPTIONS":
            resp = app.make_response(("", 204))
            resp.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type"
            resp.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
            return resp

    @app.after_request
    def _cors(resp):
        origin = request.headers.get("Origin")
        if allowed_origins == "*":
            resp.headers["Access-Control-Allow-Origin"] = "*"
        elif origin and origin in allowed_origins:
            resp.headers["Access-Control-Allow-Origin"] = origin
            resp.headers["Vary"] = "Origin"
        return resp

    # ---- auth ----
    @app.post("/v1/login")
    def login():
        # Brute-force throttle, keyed by source IP, checked before any
        # (expensive, timing-revealing) credential verification.
        source = request.remote_addr or "?"
        if limiter.blocked(source):
            raise ApiError(429, "too many sign-in attempts; try again later",
                           headers={"Retry-After": limiter.retry_after(source)})
        b = body()
        username, password = b.get("username", ""), b.get("password", "")
        role = store.verify_user(username, password)
        local = role is not None
        if role is None and auth.get("ldap_url") and password:
            if ldapauth.authenticate(
                username, password,
                url=auth["ldap_url"], user_dn=auth["ldap_user_dn"],
                allow_insecure=bool(auth.get("ldap_allow_insecure")),
            ):
                role = auth.get("ldap_role", "viewer")
        if not role:
            limiter.record_failure(source)
            raise ApiError(401, "invalid username or password")
        if local and store.mfa_enabled(username):
            code = b.get("code")
            if not code:
                raise ApiError(401, "a verification code is required", mfa_required=True)
            if not totp.verify(store.get_user(username)["mfa_secret"], code):
                limiter.record_failure(source)
                raise ApiError(401, "invalid verification code", mfa_required=True)
        limiter.reset(source)
        token = store.create_session(username, role)
        store.audit(username, "login", role)  # feeds the incident timeline
        return jsonify({"token": token, "username": username, "role": role})

    @app.post("/v1/refresh")
    def refresh():
        new = store.refresh_session(bearer() or "")
        if not new:
            raise ApiError(401, "no active session to refresh")
        return jsonify({"token": new})

    @app.post("/v1/mfa/setup")
    def mfa_setup():
        p = require("viewer")
        if not store.get_user(p["username"]):
            raise ApiError(400, "MFA is only available for local accounts")
        secret = totp.generate_secret()
        store.set_mfa_secret(p["username"], secret)
        return jsonify({"secret": secret, "otpauth_uri": totp.provisioning_uri(secret, p["username"])})

    @app.route("/v1/mfa/enable", methods=["POST"])
    @app.route("/v1/mfa/disable", methods=["POST"])
    def mfa_toggle():
        p = require("viewer")
        u = store.get_user(p["username"])
        enabling = request.path.endswith("enable")
        if enabling and not (u and u.get("mfa_secret")):
            raise ApiError(400, "run MFA setup first")
        if not enabling and not store.mfa_enabled(p["username"]):
            raise ApiError(400, "MFA is not enabled")
        if not totp.verify(u["mfa_secret"], body().get("code", "")):
            raise ApiError(400, "invalid verification code")
        store.enable_mfa(p["username"]) if enabling else store.disable_mfa(p["username"])
        store.audit(p["username"], "enable_mfa" if enabling else "disable_mfa", p["username"])
        return jsonify({"ok": True})

    # ---- health & feeds ----
    @app.get("/healthz")
    def healthz():
        return jsonify({"ok": True})

    @app.get("/readyz")
    def readyz():
        try:
            sync.current(store)
        except ValueError as exc:
            raise ApiError(503, str(exc))
        return jsonify(ok=True)

    @app.get("/v1/feeds")
    def feeds_status():
        if production:
            require("admin")
            try:
                return jsonify(snapshot=sync.active(store))
            except ValueError as exc:
                raise ApiError(503, str(exc))
        return jsonify(feeds.probe())

    # ---- analysis: turn a submitted capture into findings ----
    @app.post("/v1/analyze")
    def analyze_route():
        p = require("viewer")
        if not slots.acquire(blocking=False):
            raise ApiError(503, "All analysis slots busy", headers={"Retry-After": "5"})
        try:
            return submit(p)
        finally:
            slots.release()

    def submit(p):
        f = request.files.get("file")
        if f is None:
            raise ApiError(400, "no capture uploaded (send a file field named 'file')")
        data = None if production else f.read()
        if not production and not data:
            raise ApiError(400, "the uploaded capture is empty")
        online = request.form.get("online", "").lower() in ("1", "true", "yes")
        build = request.files.get("build")
        src = request.files.get("source")  # optional app source archive -> reachability
        if production and online:
            raise ApiError(400, "Production uses synchronized intelligence")
        try:
            feed = analyze.default_feed() if online else sync.current(store)
        except ValueError as exc:
            raise ApiError(503, str(exc))
        try:
            if production:
                result = isolated.execute(f, feed, source=src, build=build)
            else:
                result = analyze.analyze_bytes(
                    data, feed, filename=f.filename or "", online=online,
                    build=build.read() if build is not None else None,
                    source=src.read() if src else None, source_name=(src.filename if src else "") or "",
                )
        except ValueError as e:
            raise ApiError(400, str(e))
        except RuntimeError as e:
            if production:
                raise ApiError(503, "Analysis process unavailable")
            raise ApiError(501, f"cannot analyze this capture on the server: {e}")
        result["id"] = store.save_report(p["username"], f.filename or "capture", result)  # per-user history
        store.audit(p["username"], "analyze",
                    f"{f.filename or 'capture'} ({result['mode']}{', online' if online else ''}{', +source' if src else ''})")
        return jsonify(result)

    @app.get("/v1/reports/<before>/compare/<after>")
    def compare_reports(before, after):
        owner = require("viewer")["username"]
        first, last = (store.get_report(owner, rid) for rid in (before, after))
        if not first or not last:
            raise ApiError(404, "unknown report")
        if any("evidence_hash" not in r.get("metadata", {}) or "inventory" not in r for r in (first, last)):
            raise ApiError(400, "two inventory reports required")
        return jsonify(operations.compare(first, last))

    @app.get("/v1/agents/<id>/timeline")
    def workload_timeline(id):
        require("viewer")
        if not store.get_agent(id):
            raise ApiError(404, "unknown agent")
        return jsonify(events=operations.timeline(store, id))

    @app.post("/v1/agents/<id>/captures/<int:capture>/jobs")
    def queue_job(id, capture):
        owner = require("viewer")["username"]
        if not store.get_capture(id, capture):
            raise ApiError(404, "unknown capture")
        try:
            job = operations.enqueue(store, owner, id, capture)
        except ValueError as exc:
            raise ApiError(503, str(exc))
        store.audit(owner, "queue_analysis", job)
        return jsonify(id=job), 202

    @app.get("/v1/agents/<id>/captures/<int:capture>/inventory")
    def incremental_inventory(id, capture):
        require("admin")
        try:
            baseline = int(request.args["from"]) if "from" in request.args else None
            return jsonify(operations.inventory_delta(store, id, capture, baseline))
        except (ValueError, KeyError, TypeError, AttributeError):
            raise ApiError(400, "Invalid snapshot or incompatible baseline")

    @app.get("/v1/queue")
    def queue_metrics():
        require("admin")
        return jsonify(lifecycle.metrics(store))

    @app.post("/v1/jobs/<job>/retry")
    def retry_job(job):
        owner = require("admin" if production else "viewer")["username"]
        if not lifecycle.retry(store, owner, job):
            raise ApiError(409, "No retryable job for this owner")
        store.audit(owner, "retry_job", job)
        return jsonify(id=job), 202

    @app.get("/v1/jobs/<job>")
    def get_job(job):
        result = operations.job_status(store, require("viewer")["username"], job)
        if not result:
            raise ApiError(404, "unknown job")
        return jsonify(result)

    @app.get("/v1/reports")
    def reports_list():
        p = require("viewer")
        return jsonify({"reports": store.list_reports(p["username"])})

    @app.get("/v1/reports/<rid>")
    @app.get("/v1/reports/<rid>/cyclonedx", defaults={"bom": True})
    def report_get(rid, bom=False):
        p = require("viewer")
        rep = store.get_report(p["username"], rid)
        if not rep:
            raise ApiError(404, "unknown report")
        if bom:
            from .sbom import export
            try:
                data = export(rep)
            except ValueError as exc:
                raise ApiError(422, str(exc)) from exc
            return app.response_class(data, mimetype="application/vnd.cyclonedx+json", headers={
                "Content-Disposition": 'attachment; filename="runtime.cdx.json"', "Cache-Control": "private, no-store"})
        return jsonify(rep)

    @app.delete("/v1/reports/<rid>")
    def report_delete(rid):
        p = require("viewer")
        if not store.delete_report(p["username"], rid):
            raise ApiError(404, "unknown report")
        store.audit(p["username"], "delete_report", rid)
        return jsonify({"ok": True})

    # ---- incident investigation ----
    @app.get("/v1/search")
    def search():
        require("viewer")
        results = store.search_evidence(
            request.args.get("q", ""), request.args.get("kind"), request.args.get("case")
        )
        return jsonify({"results": results})

    @app.get("/v1/notes")
    def notes_get():
        require("viewer")
        return jsonify({"notes": store.list_notes(request.args.get("case", ""))})

    @app.post("/v1/notes")
    def notes_add():
        p = require("viewer")  # any signed-in investigator can annotate
        b = body()
        nid = store.add_note(b.get("case", "default"), p["username"], b.get("body", ""), b.get("evidence_id"))
        store.audit(p["username"], "add_note", b.get("case", "default"))
        return jsonify({"id": nid}), 201

    @app.get("/v1/cases/<case>/export")
    def export_case(case):
        require("viewer")
        return jsonify(store.export_case(case))

    @app.post("/v1/evidence")
    def evidence_add():
        p = require("admin")
        b = body()
        store.add_evidence(b.get("case", "default"), b.get("kind", "note"), b.get("key", ""), b.get("data", {}), b.get("source", p["username"]))
        return jsonify({"ok": True}), 201

    @app.post("/v1/evidence/batch")
    def evidence_batch():
        p = require("admin")
        b = body()
        n = store.add_evidence_batch(b.get("case", "default"), b.get("items", []), b.get("source", p["username"]))
        store.audit(p["username"], "ingest_evidence", f"{n} items -> {b.get('case', 'default')}")
        return jsonify({"ingested": n}), 201

    @app.post("/v1/assist")
    def assist_route():
        p = require("viewer")
        if not os.environ.get("SENTINEL_AI_API_KEY") and os.environ.get("SENTINEL_AI_PROVIDER") != "local":
            raise ApiError(503, "AI assistant is not configured on the server")
        b = body()
        question = b.get("question", "")
        if b.get("case"):
            bundle = store.export_case(b["case"])
            evidence = bundle["evidence"]
        else:
            evidence = store.search_evidence(question, limit=50)
        try:
            from sentinel_assistant import assistant, providers

            result = assistant.answer(question, evidence, providers.config_from_env())
        except Exception as e:  # noqa: BLE001 — surface provider/config errors to the operator
            raise ApiError(502, f"assistant error: {e}")
        store.audit(p["username"], "assist", question[:60])
        return jsonify(result)

    # ---- agents ----
    @app.post("/v1/enroll")
    def enroll():
        if not hmac.compare_digest(request.headers.get("X-Enroll-Token", ""), enroll_token):
            raise ApiError(403, "invalid enroll token")
        b = body()
        agent_id, token = store.enroll(b.get("name", "unnamed"), b.get("version", "unknown"))
        return jsonify({"agent_id": agent_id, "token": token}), 201

    @app.get("/v1/enroll-info")
    def enroll_info():
        require("admin")  # the enroll token provisions agents — admin only
        return jsonify({"enroll_token": enroll_token})

    @app.get("/v1/agents")
    def agents_list():
        require("viewer")
        return jsonify({"agents": store.list_agents()})

    @app.get("/v1/agents/<id>")
    def agent_get(id):
        require("viewer")
        agent = store.get_agent(id)
        if not agent:
            raise ApiError(404, "unknown agent")
        return jsonify({"agent": agent, "results": store.get_results(id, summary=request.args.get("summary") == "1")})

    @app.get("/v1/agents/<id>/captures/<int:result_id>")
    def agent_capture(id, result_id):
        require("viewer")
        raw = store.get_capture(id, result_id) if store.get_agent(id) else None
        if not raw:
            raise ApiError(404, "unknown workload capture")
        return app.response_class(raw.encode(), mimetype="application/json", headers={
            "Cache-Control": "private, no-store", "Content-Disposition": 'attachment; filename="capture.json"'})

    @app.post("/v1/agents/<id>/<action>")
    def agent_action(id, action):
        if action in ("heartbeat", "results"):
            if not store.authenticate(id, bearer() or ""):
                raise ApiError(401, "invalid agent token")
            b = body()
            if action == "heartbeat":
                return jsonify(store.heartbeat(id, b.get("version", "unknown"), b.get("status", "ok")))
            if production and "capture_json" not in b:
                raise ApiError(400, "Signed workload capture required")
            if "capture_json" in b:
                from sentinel_agent.evidence import digest
                from sentinel_agent.receipt import verify
                raw = b["capture_json"]
                try:
                    if not isinstance(raw, str) or len(raw.encode()) > 16 * 1024 * 1024 or digest(raw.encode()) != b.get("evidence_hash"):
                        raise ValueError
                    if production or "collector_receipt" in b:
                        verify(b.get("collector_receipt"), raw.encode(), id)
                        b = {key: b.get(key) for key in ("capture_json", "collector_receipt", "target",
                                                         "acquired_at", "evidence_hash", "version")}
                    data = json.loads(raw)
                    target = data["target"]
                    if (not isinstance(target, dict) or not isinstance(target.get("system"), str)
                            or not target["system"] or not target.get("process")
                            or not isinstance(data["acquired_at"], str)
                            or type(target.get("pid")) is not int or target["pid"] <= 0
                            or target["process"].lower().startswith("sentinel-")
                            or target != b.get("target") or data["acquired_at"] != b.get("acquired_at")):
                        raise ValueError
                    context = data.get("context") or {}
                    if not isinstance(context, dict) or any(
                            v is not None and not isinstance(v, str) for v in
                            (target.get("instance_id"), target.get("container_id"), context.get("deployment"),
                             context.get("namespace"), context.get("cluster"), context.get("cloud_account"))):
                        raise ValueError
                    if "node_packages" in data or "java_packages" in data or "runtime_packages" in data:
                        if "python_top_level" in data:
                            raise ValueError
                        b["loaded"] = [item["name"] for item in data.get("node_packages", data.get("java_packages", data.get("runtime_packages")))]
                        b["installed"] = None
                    else:
                        b["loaded"] = data["python_top_level"]
                        b["installed"] = len(data["distributions"])
                    if not isinstance(b["loaded"], list) or not all(isinstance(m, str) for m in b["loaded"]):
                        raise ValueError
                except (ValueError, KeyError, TypeError, AttributeError):
                    raise ApiError(400, "invalid workload capture or digest")
            result_id = store.add_result(id, b)
            return jsonify({"ok": True, "result_id": result_id}), 202
        if action == "upgrade":
            p = require("admin")
            request_data = body()
            version = request_data.get("version") if isinstance(request_data, dict) else None
            try:
                fleet.release(version)
            except ValueError as exc:
                raise ApiError(400, str(exc))
            if not store.get_agent(id):
                raise ApiError(404, "unknown agent")
            store.queue_upgrade(id, version)
            store.audit(p["username"], "upgrade_agent", f"{id}@{version}")
            return jsonify({"ok": True})
        raise ApiError(404, "not found")

    @app.put("/v1/agents/<id>/config")
    def agent_config(id):
        p = require("admin")
        try:
            request_data = body()
            config = fleet.policy(request_data.get("config") if isinstance(request_data, dict) else None)
        except ValueError as exc:
            raise ApiError(400, str(exc))
        if not store.get_agent(id):
            raise ApiError(404, "unknown agent")
        store.set_config(id, config)
        store.audit(p["username"], "set_config", id)
        return jsonify({"ok": True})

    @app.delete("/v1/agents/<id>")
    def agent_delete(id):
        p = require("admin")
        store.remove(id)
        store.audit(p["username"], "remove_agent", id)
        return jsonify({"ok": True})

    # ---- users & api keys (admin) ----
    @app.get("/v1/users")
    def users_list():
        require("admin")
        return jsonify({"users": store.list_users()})

    @app.post("/v1/users")
    def users_create():
        p = require("admin")
        b = body()
        try:
            store.create_user(b.get("username", ""), b.get("password", ""), b.get("role", "viewer"))
        except ValueError as e:
            raise ApiError(400, str(e))
        store.audit(p["username"], "create_user", b.get("username", ""))
        return jsonify({"ok": True}), 201

    @app.put("/v1/users/<name>/password")
    def user_password(name):
        p = require("admin")
        if not store.set_password(name, body().get("password", "")):
            raise ApiError(404, "unknown user")
        store.audit(p["username"], "set_password", name)
        return jsonify({"ok": True})

    @app.delete("/v1/users/<name>")
    def user_delete(name):
        p = require("admin")
        if not store.delete_user(name):
            raise ApiError(404, "unknown user")
        store.audit(p["username"], "delete_user", name)
        return jsonify({"ok": True})

    @app.get("/v1/apikeys")
    def apikeys_list():
        require("admin")
        return jsonify({"api_keys": store.list_api_keys()})

    @app.post("/v1/apikeys")
    def apikeys_create():
        p = require("admin")
        b = body()
        try:
            kid, key = store.create_api_key(p["username"], b.get("name", "key"), b.get("role", "viewer"))
        except ValueError as e:
            raise ApiError(400, str(e))
        store.audit(p["username"], "create_api_key", kid)
        return jsonify({"id": kid, "key": key}), 201  # shown once

    @app.delete("/v1/apikeys/<kid>")
    def apikey_delete(kid):
        p = require("admin")
        if not store.delete_api_key(kid):
            raise ApiError(404, "unknown api key")
        store.audit(p["username"], "delete_api_key", kid)
        return jsonify({"ok": True})

    @app.get("/v1/audit")
    def audit_list():
        require("admin")
        return jsonify({"audit": store.list_audit()})

    # ---- optional: serve the dashboard same-origin (no CORS, no address to type) ----
    if dashboard_dir:
        from flask import send_from_directory

        @app.get("/")
        @app.get("/<path:path>")
        def dashboard(path: str = ""):
            # Never shadow the API; unknown API paths stay JSON 404.
            if path.startswith("v1/") or path == "healthz":
                raise ApiError(404, "not found")
            target = os.path.join(dashboard_dir, path)
            if path and os.path.isfile(target):
                return send_from_directory(dashboard_dir, path)
            return send_from_directory(dashboard_dir, "index.html")  # SPA fallback

    return app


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
    dashboard_dir: str | None = None,
):
    """Build the WSGI app and wrap it in a threaded Werkzeug server, which
    exposes serve_forever() / shutdown() / server_address."""
    from werkzeug.serving import make_server as _wsgi_server

    logging.getLogger("werkzeug").setLevel(logging.ERROR)  # quiet per-request access logs
    app = create_app(store, admin_token, enroll_token, allowed_origins, auth, limiter, dashboard_dir)

    ssl_context = None
    if tls_cert and tls_key:
        ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_context.load_cert_chain(tls_cert, tls_key)

    return _wsgi_server(host, port, app, threaded=True, ssl_context=ssl_context)
