"""Real HTTP: control plane + the agent fleet client talking to each other."""
import json
import threading
import time
import urllib.error
import urllib.request

import pytest
from sentinel_control import totp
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


def test_enroll_info_returns_token_for_admin(server):
    assert _admin(f"{server}/v1/enroll-info")["enroll_token"] == ENROLL
    # viewers must not see the provisioning token
    req = urllib.request.Request(f"{server}/v1/enroll-info")  # no auth
    with pytest.raises(urllib.error.HTTPError) as e:
        urllib.request.urlopen(req)
    assert e.value.code == 401


def test_full_agent_lifecycle(server, tmp_path):
    # Enroll via the real client, then heartbeat + upload a scan.
    state = fleet.enroll(server, ENROLL, "web-01")
    assert fleet.heartbeat(state)["command"] is None
    import subprocess
    import sys

    artifact = tmp_path / "target.json"
    artifact.write_bytes(subprocess.check_output([
        sys.executable, "-c", "import json; from sentinel_agent.capture import snapshot; print(json.dumps(snapshot()))"
    ]))
    fleet.upload_scan(state, artifact)

    # Admin sees the agent, healthy, with its uploaded result.
    agents = _admin(f"{server}/v1/agents")["agents"]
    assert len(agents) == 1 and agents[0]["health"] == "healthy"
    detail = _admin(f"{server}/v1/agents/{state['agent_id']}")
    assert detail["results"][0]["payload"]["loaded"]
    result = detail["results"][0]
    summary = _admin(f"{server}/v1/agents/{state['agent_id']}?summary=1")["results"][0]
    assert summary["capture_id"] == result["capture_id"]
    assert "snapshot" in result["payload"] and "snapshot" not in summary["payload"]
    assert "capture_json" not in summary["payload"]
    url = f"{server}/v1/agents/{state['agent_id']}/captures/{result['capture_id']}"
    with urllib.request.urlopen(urllib.request.Request(url, headers={"Authorization": f"Bearer {ADMIN}"})) as res:
        assert res.read() == artifact.read_bytes()
    with pytest.raises(urllib.error.HTTPError):
        urllib.request.urlopen(url)
    with pytest.raises(urllib.error.HTTPError) as err:
        _admin(url.replace(state["agent_id"], "another"))
    assert err.value.code == 404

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


def _call(server, path, method="GET", token=None, body=None, enroll=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if enroll:
        headers["X-Enroll-Token"] = enroll
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(server + path, data=data, method=method, headers=headers)
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read() or b"{}")


def test_login_and_role_based_access(server):
    # The bootstrap admin token creates a viewer and an admin account.
    _call(server, "/v1/users", "POST", ADMIN, {"username": "val", "password": "pw", "role": "viewer"})
    _call(server, "/v1/users", "POST", ADMIN, {"username": "adm", "password": "pw", "role": "admin"})

    with pytest.raises(urllib.error.HTTPError) as e:
        _call(server, "/v1/login", "POST", body={"username": "val", "password": "nope"})
    assert e.value.code == 401

    viewer = _call(server, "/v1/login", "POST", body={"username": "val", "password": "pw"})
    assert viewer["role"] == "viewer"
    admin = _call(server, "/v1/login", "POST", body={"username": "adm", "password": "pw"})["token"]

    state = fleet.enroll(server, ENROLL, "web-01")
    aid = state["agent_id"]

    # Viewer may read the fleet but not manage it.
    assert "agents" in _call(server, "/v1/agents", token=viewer["token"])
    with pytest.raises(urllib.error.HTTPError) as e:
        _call(server, f"/v1/agents/{aid}", "DELETE", token=viewer["token"])
    assert e.value.code == 403

    # Admin (session token, not the bootstrap token) may manage it.
    _call(server, f"/v1/agents/{aid}", "DELETE", token=admin)

    # The admin action was audited.
    actions = [a["action"] for a in _call(server, "/v1/audit", token=ADMIN)["audit"]]
    assert "remove_agent" in actions and "create_user" in actions


def test_unauthenticated_and_viewer_cannot_create_users(server):
    with pytest.raises(urllib.error.HTTPError) as e:
        _call(server, "/v1/users", "POST", body={"username": "x", "password": "y"})
    assert e.value.code == 401
    _call(server, "/v1/users", "POST", ADMIN, {"username": "val", "password": "pw", "role": "viewer"})
    vtok = _call(server, "/v1/login", "POST", body={"username": "val", "password": "pw"})["token"]
    with pytest.raises(urllib.error.HTTPError) as e:
        _call(server, "/v1/users", "POST", vtok, {"username": "evil", "password": "pw", "role": "admin"})
    assert e.value.code == 403


def test_mfa_enrollment_then_required_at_login(server):
    _call(server, "/v1/users", "POST", ADMIN, {"username": "mia", "password": "pw", "role": "viewer"})
    tok = _call(server, "/v1/login", "POST", body={"username": "mia", "password": "pw"})["token"]
    secret = _call(server, "/v1/mfa/setup", "POST", tok)["secret"]
    _call(server, "/v1/mfa/enable", "POST", tok, {"code": totp._code_at(secret, int(time.time()) // 30)})

    # Password alone no longer suffices.
    with pytest.raises(urllib.error.HTTPError) as e:
        _call(server, "/v1/login", "POST", body={"username": "mia", "password": "pw"})
    assert e.value.code == 401

    # Password + current code works.
    code = totp._code_at(secret, int(time.time()) // 30)
    assert _call(server, "/v1/login", "POST", body={"username": "mia", "password": "pw", "code": code})["role"] == "viewer"


def test_api_key_authenticates_with_its_role(server):
    key = _call(server, "/v1/apikeys", "POST", ADMIN, {"name": "ci", "role": "viewer"})["key"]
    assert "agents" in _call(server, "/v1/agents", token=key)  # viewer read works
    state = fleet.enroll(server, ENROLL, "web-01")
    with pytest.raises(urllib.error.HTTPError) as e:
        _call(server, f"/v1/agents/{state['agent_id']}", "DELETE", token=key)  # viewer cannot delete
    assert e.value.code == 403


def test_investigation_search_notes_and_export(server):
    _call(server, "/v1/users", "POST", ADMIN, {"username": "inv", "password": "pw", "role": "viewer"})
    vtok = _call(server, "/v1/login", "POST", body={"username": "inv", "password": "pw"})["token"]

    # Admin ingests a CVE; a viewer can search it but not ingest.
    _call(server, "/v1/evidence", "POST", ADMIN, {"case": "inc1", "kind": "cve", "key": "CVE-2020-14343", "data": {"pkg": "pyyaml"}})
    res = _call(server, "/v1/search?q=CVE-2020", token=vtok)["results"]
    assert any(r["kind"] == "cve" for r in res)
    with pytest.raises(urllib.error.HTTPError) as e:
        _call(server, "/v1/evidence", "POST", vtok, {"case": "inc1", "kind": "x", "key": "y"})
    assert e.value.code == 403

    # A viewer can annotate; notes carry the author; export bundles it all.
    _call(server, "/v1/notes", "POST", vtok, {"case": "inc1", "body": "investigating"})
    notes = _call(server, "/v1/notes?case=inc1", token=vtok)["notes"]
    assert notes[0]["body"] == "investigating" and notes[0]["author"] == "inv"
    export = _call(server, "/v1/cases/inc1/export", token=vtok)
    assert export["case"] == "inc1" and len(export["notes"]) == 1


def test_assist_endpoint_requires_server_configuration(server, monkeypatch):
    monkeypatch.delenv("SENTINEL_AI_API_KEY", raising=False)
    monkeypatch.setenv("SENTINEL_AI_PROVIDER", "anthropic")
    with pytest.raises(urllib.error.HTTPError) as e:
        _call(server, "/v1/assist", "POST", ADMIN, {"question": "why is this critical"})
    assert e.value.code == 503  # keys live server-side; not configured here


def test_session_refresh_endpoint(server):
    _call(server, "/v1/users", "POST", ADMIN, {"username": "u", "password": "pw", "role": "viewer"})
    tok = _call(server, "/v1/login", "POST", body={"username": "u", "password": "pw"})["token"]
    new = _call(server, "/v1/refresh", "POST", tok)["token"]
    assert new != tok
    assert "agents" in _call(server, "/v1/agents", token=new)  # new token works
    with pytest.raises(urllib.error.HTTPError) as e:
        _call(server, "/v1/agents", token=tok)  # old token rotated out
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


@pytest.mark.parametrize("wrapped", [True, False])
def test_ingest_and_explain_report(server, monkeypatch, tmp_path, wrapped):
    from sentinel_assistant import providers
    from sentinel_control import ingest_cli

    findings = [{"distribution": "widget", "version": "1", "cve": "CVE-2020-14343",
                 "observed_calls": ["widget.load"], "states": {"executed": True}, "risk": 80}]
    path = tmp_path / "input.json"
    path.write_text(json.dumps({"findings": findings} if wrapped else findings))
    assert ingest_cli.main(["--server", server, "--token", ADMIN, "--findings", str(path)]) == 0
    monkeypatch.setenv("SENTINEL_AI_PROVIDER", "local")
    monkeypatch.setattr(providers, "complete", lambda *_: "Fabricated [1]")
    result = _admin(server + "/v1/assist", "POST", {"case": "default", "question": "CVE-2020-14343"})
    assert result["cited"][0]["key"] == "CVE-2020-14343"
    assert "widget.load" in result["answer"] and "Fabricated" not in result["answer"]
