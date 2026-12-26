"""Real HTTP: control plane + the agent fleet client talking to each other."""
import json
import threading
import urllib.error
import urllib.request

import pytest
from sentinel_control.server import make_server
from sentinel_control.store import Store

from sentinel_agent import fleet

ADMIN = "admin-secret"
ENROLL = "enroll-secret"


@pytest.fixture()
def server():
    httpd = make_server(Store(), ADMIN, ENROLL, host="127.0.0.1", port=0, allowed_origins={"http://localhost:4173"})
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    host, port = httpd.server_address
    yield f"http://{host}:{port}"
    httpd.shutdown()


def _admin(url, method="GET", body=None):
    req = urllib.request.Request(
        url, data=json.dumps(body).encode() if body else None, method=method,
        headers={"Authorization": f"Bearer {ADMIN}", "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read())


def test_enroll_requires_valid_token(server):
    with pytest.raises(urllib.error.HTTPError) as e:
        fleet.enroll(server, "wrong-token", "web-01")
    assert e.value.code == 403


def test_full_agent_lifecycle(server):
    # Enroll via the real client, then heartbeat + upload a scan.
    state = fleet.enroll(server, ENROLL, "web-01")
    assert fleet.heartbeat(state)["command"] is None
    fleet.upload_scan(state)

    # Admin sees the agent, healthy, with its uploaded result.
    agents = _admin(f"{server}/v1/agents")["agents"]
    assert len(agents) == 1 and agents[0]["health"] == "healthy"
    detail = _admin(f"{server}/v1/agents/{state['agent_id']}")
    assert detail["results"][0]["payload"]["loaded"]

    # Remote config reaches the agent on its next heartbeat.
    _admin(f"{server}/v1/agents/{state['agent_id']}/config", "PUT", {"config": {"scan_interval": 15}})
    assert fleet.heartbeat(state)["config"] == {"scan_interval": 15}

    # Queued upgrade is delivered once.
    _admin(f"{server}/v1/agents/{state['agent_id']}/upgrade", "POST", {"version": "0.9.0"})
    assert fleet.heartbeat(state)["command"]["action"] == "upgrade"

    # Removal revokes the token.
    _admin(f"{server}/v1/agents/{state['agent_id']}", "DELETE")
    with pytest.raises(urllib.error.HTTPError) as e:
        fleet.heartbeat(state)
    assert e.value.code == 401


def test_admin_endpoints_reject_without_token(server):
    with pytest.raises(urllib.error.HTTPError) as e:
        urllib.request.urlopen(f"{server}/v1/agents")
    assert e.value.code == 401


def test_cors_allows_the_dashboard_origin(server):
    # Preflight.
    req = urllib.request.Request(
        f"{server}/v1/agents", method="OPTIONS", headers={"Origin": "http://localhost:4173"}
    )
    with urllib.request.urlopen(req) as r:
        assert r.status == 204
        assert r.headers["Access-Control-Allow-Origin"] == "http://localhost:4173"
        assert "Authorization" in r.headers["Access-Control-Allow-Headers"]
    # Actual request echoes the allowed origin.
    req = urllib.request.Request(
        f"{server}/v1/agents", headers={"Authorization": f"Bearer {ADMIN}", "Origin": "http://localhost:4173"}
    )
    with urllib.request.urlopen(req) as r:
        assert r.headers["Access-Control-Allow-Origin"] == "http://localhost:4173"
