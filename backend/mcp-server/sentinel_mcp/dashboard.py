"""Dashboard actions with operator-configured destinations and access."""
from functools import lru_cache
import os
from pathlib import Path
import re
import secrets
from urllib.parse import quote, urlsplit

import httpx

session_token = None

READ = {
    "health": "/healthz", "ready": "/readyz", "feeds": "/v1/feeds",
    "reports": "/v1/reports", "report": "/v1/reports/{id}",
    "cyclonedx": "/v1/reports/{id}/cyclonedx", "compare": "/v1/reports/{id}/compare/{other}",
    "agents": "/v1/agents", "agent": "/v1/agents/{id}", "timeline": "/v1/agents/{id}/timeline",
    "capture": "/v1/agents/{id}/captures/{other}", "inventory": "/v1/agents/{id}/captures/{other}/inventory",
    "queue": "/v1/queue", "job": "/v1/jobs/{id}", "search": "/v1/search", "notes": "/v1/notes",
    "case": "/v1/cases/{id}/export", "users": "/v1/users", "keys": "/v1/apikeys",
    "audit": "/v1/audit", "enrollment": "/v1/enroll-info",
}
WRITE = {
    "delete_report": ("DELETE", READ["report"]), "delete_agent": ("DELETE", READ["agent"]),
    "configure_agent": ("PUT", "/v1/agents/{id}/config"), "upgrade_agent": ("POST", "/v1/agents/{id}/upgrade"),
    "queue_capture": ("POST", "/v1/agents/{id}/captures/{other}/jobs"), "retry_job": ("POST", "/v1/jobs/{id}/retry"),
    "add_note": ("POST", READ["notes"]), "evidence": ("POST", "/v1/evidence"),
    "batch_evidence": ("POST", "/v1/evidence/batch"), "create_user": ("POST", READ["users"]),
    "delete_user": ("DELETE", "/v1/users/{id}"), "password": ("PUT", "/v1/users/{id}/password"),
    "create_key": ("POST", READ["keys"]), "delete_key": ("DELETE", "/v1/apikeys/{id}"),
    "mfa_setup": ("POST", "/v1/mfa/setup"), "mfa_enable": ("POST", "/v1/mfa/enable"),
    "mfa_disable": ("POST", "/v1/mfa/disable"),
}
LOCAL = ("installed", "installed-scan", "processes", "capture", "review", "scan", "advisories", "nvd")


def require(flag):
    if os.getenv("SENTINEL_MCP_" + flag) != "1":
        raise PermissionError(f"Operator must enable SENTINEL_MCP_{flag}=1")


def input_file(path):
    folder = os.environ.get("SENTINEL_MCP_INPUT")
    if not folder:
        raise PermissionError("Configure SENTINEL_MCP_INPUT for file access")
    root = Path(folder).resolve(strict=True)
    if not path or Path(path).anchor or ":" in path or ".." in Path(path).parts:
        raise ValueError("Use a relative file name inside the input directory")
    item = (root / path).resolve(strict=True)
    if not item.is_relative_to(root) or not item.is_file() or item.stat().st_size > 64 * 1024 * 1024:
        raise ValueError("Expected an input file up to 64 MiB")
    return item


def route(pattern, id, other):
    def segment(value):
        if not value or value in (".", "..") or re.search(r"[/\\%?#\x00-\x1f]", value):
            raise ValueError("Missing or invalid resource identifier")
        return quote(value, safe="")
    return pattern.format(id=segment(id) if "{id}" in pattern else "",
                          other=segment(other) if "{other}" in pattern else "")


def request(method, path, **options):
    url = os.getenv("SENTINEL_MCP_URL", "")
    origin = urlsplit(url)
    if (not origin.hostname or origin.username is not None or origin.path not in ("", "/")
            or origin.query or origin.fragment or "\\" in url
            or not (origin.scheme == "https" or
                    (origin.scheme == "http" and origin.hostname in ("localhost", "127.0.0.1", "::1")))):
        raise ValueError("Configure SENTINEL_MCP_URL with a trusted HTTPS or loopback origin")
    token = session_token or os.getenv("SENTINEL_MCP_TOKEN")
    headers = {"Authorization": "Bearer " + token} if token else {}
    with httpx.Client(timeout=90, trust_env=False, follow_redirects=False) as client:
        result = client.request(method, url.rstrip("/") + path, headers=headers, **options)
    if not result.is_success:
        raise RuntimeError(f"Sentinel returned HTTP {result.status_code} for {method} {path}")
    if not result.content:
        return {"ok": True}
    try:
        return result.json()
    except ValueError:
        if path.endswith("/export") or "/captures/" in path:
            import base64
            return {"base64": base64.b64encode(result.content).decode("ascii")}
        raise ValueError("Expected a Sentinel JSON response") from None


@lru_cache(maxsize=1)
def inspector():
    from flask import Flask
    from sentinel_control.local import inspector as blueprint
    app = Flask(__name__)
    key = secrets.token_urlsafe()
    app.register_blueprint(blueprint(key, 8787))
    return app, key


def workstation(operation, body):
    require("LOCAL")
    if operation not in LOCAL:
        raise ValueError("Unknown workstation action")
    if (operation in ("advisories", "nvd") or body.get("online") or body.get("reputation")
            or (operation == "review" and body.get("action") == "start")):
        require("ONLINE")
    app, key = inspector()
    origin = "http://127.0.0.1:8787"
    response = app.test_client().post("/v1/local/" + operation, json=body, base_url=origin,
                                      headers={"Authorization": "Bearer " + key, "Origin": origin})
    if not response.is_json or response.status_code != 200:
        raise RuntimeError(response.json["error"] if response.is_json else "Workstation request failed")
    return response.json
