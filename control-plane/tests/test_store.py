"""Registry logic — no network."""
import time

from sentinel_control.store import Store


def test_enroll_then_authenticate():
    s = Store()
    aid, token = s.enroll("web-01", "0.1.0")
    assert s.authenticate(aid, token)
    assert not s.authenticate(aid, "wrong")
    assert not s.authenticate("deadbeefdeadbeef", token)


def test_heartbeat_tracks_version_and_delivers_config():
    s = Store()
    aid, _ = s.enroll("web-01", "0.1.0")
    s.set_config(aid, {"scan_interval": 60})
    out = s.heartbeat(aid, "0.2.0", "ok")
    assert out["config"] == {"scan_interval": 60}
    assert s.get_agent(aid)["version"] == "0.2.0"  # version tracking


def test_upgrade_command_delivered_once():
    s = Store()
    aid, _ = s.enroll("web-01", "0.1.0")
    s.queue_upgrade(aid, "0.3.0")
    first = s.heartbeat(aid, "0.1.0", "ok")
    assert first["command"] == {"action": "upgrade", "version": "0.3.0"}
    assert s.heartbeat(aid, "0.1.0", "ok")["command"] is None  # not repeated


def test_remove_blocks_auth_and_signals_agent():
    s = Store()
    aid, token = s.enroll("web-01", "0.1.0")
    s.remove(aid)
    assert not s.authenticate(aid, token)  # token no longer valid
    assert s.get_agent(aid)["removed"] is True


def test_health_from_last_seen():
    s = Store(stale_after=90, offline_after=300)
    now = time.time()
    assert s.health(None) == "pending"
    assert s.health(now - 10, now) == "healthy"
    assert s.health(now - 120, now) == "stale"
    assert s.health(now - 600, now) == "offline"


def test_results_are_stored_newest_first():
    s = Store()
    aid, _ = s.enroll("web-01", "0.1.0")
    s.add_result(aid, {"loaded": ["a"]})
    s.add_result(aid, {"loaded": ["a", "b"]})
    res = s.get_results(aid)
    assert len(res) == 2 and res[0]["payload"]["loaded"] == ["a", "b"]
