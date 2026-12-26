"""OIDC/OAuth: userinfo validation + role mapping, and server wiring."""
import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from sentinel_control import oidc
from sentinel_control.server import make_server
from sentinel_control.store import Store


class _UserInfo(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.headers.get("Authorization") == "Bearer good":
            body = json.dumps({"email": "ada@example.com", "groups": ["sentinel-admins"]}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(401)
            self.send_header("Content-Length", "0")
            self.end_headers()


@pytest.fixture()
def userinfo():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _UserInfo)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    h, p = httpd.server_address
    oidc._cache.clear()
    yield f"http://{h}:{p}/userinfo"
    httpd.shutdown()


def test_valid_token_maps_to_role(userinfo):
    claims = oidc.validate("good", userinfo)
    assert claims and claims["email"] == "ada@example.com"
    assert oidc.role_for(claims, "sentinel-admins") == "admin"
    assert oidc.role_for(claims, "other-group") == "viewer"
    assert oidc.principal(claims) == "ada@example.com"


def test_invalid_token_rejected(userinfo):
    assert oidc.validate("bad", userinfo) is None


def test_server_accepts_oidc_bearer(userinfo):
    httpd = make_server(
        Store(), "root-tok", "enroll", port=0,
        auth={"oidc_userinfo": userinfo, "oidc_admin_group": "sentinel-admins"},
    )
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    h, p = httpd.server_address
    base = f"http://{h}:{p}"
    try:
        req = urllib.request.Request(f"{base}/v1/agents", headers={"Authorization": "Bearer good"})
        with urllib.request.urlopen(req) as r:
            assert "agents" in json.loads(r.read())
        req = urllib.request.Request(f"{base}/v1/agents", headers={"Authorization": "Bearer bad"})
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(req)
        assert e.value.code == 401
    finally:
        httpd.shutdown()
