import json
import pytest

from sentinel_control.server import create_app
from sentinel_control.store import Store
from sentinel_control import analyze, operations
from sentinel_agent import fleet


def sample(stamp, modules, version="1", instance="a", container="orders"):
    return {"target": {"instance_id": instance * 64, "pid": 42, "system": "host",
                       "process": "orders", "container_id": container},
            "acquired_at": f"2026-01-01T00:00:0{stamp}Z", "python_top_level": modules,
            "distributions": ["widget"], "inventory": True, "versions": {"widget": version}}


def test_timeline_and_comparison(tmp_path):
    path = str(tmp_path / "db")
    store = Store(path)
    agent, _ = store.enroll("host", "1")
    for capture in [sample(1, []), sample(3, []), sample(2, ["widget"]), sample(4, [], "2", "b", "new")]:
        store.add_result(agent, {"capture_json": json.dumps(capture)})
    events = operations.timeline(Store(path), agent)
    assert [event["loaded"] for event in events][1] == ["widget"]
    assert events[2]["no_longer_loaded"] == ["widget"]
    assert events[3]["instance_changed"] and events[3]["container_changed"]
    assert events[3]["no_longer_loaded"] == []
    first, last = [analyze.analyze_bytes(json.dumps(c).encode(), analyze.default_feed())
                   for c in (sample(1, ["widget"]), sample(4, [], "2"))]
    diff = operations.compare(first, last)
    assert diff["removed"][0]["version"] == "1"
    assert diff["added"][0]["version"] == "2"


def test_job_owner_and_restart(tmp_path):
    path = str(tmp_path / "db")
    db = Store(path)
    agent, _ = db.enroll("host", "1")
    db.add_result(agent, {"capture_json": json.dumps(sample(1, ["widget"]))})
    app = create_app(db, "root", "enroll").test_client()
    headers = {"Authorization": "Bearer root"}
    url = f"/v1/agents/{agent}/captures/1/jobs"
    assert app.post(url).status_code == 401
    job = app.post(url, headers=headers).get_json()["id"]
    assert operations.work(Store(path))
    assert not operations.work(db)
    route = "/v1/jobs/" + job
    assert app.get(route, headers={"Authorization": "Bearer " + db.create_session("other", "viewer")}).status_code == 404
    result = app.get(route, headers=headers).get_json()
    assert result["status"] == "complete"
    assert app.get("/v1/reports/" + result["report_id"], headers=headers).get_json()["inventory"]


def test_policy(tmp_path):
    with pytest.raises(ValueError):
        fleet.policy({"scan_interval": 0})
    with pytest.raises(ValueError):
        fleet.policy({"artifact": "/other"})
    with pytest.raises(ValueError):
        fleet.stage_upgrade(tmp_path, "../other")


def test_upgrade_approval_and_pause(tmp_path, monkeypatch):
    import hashlib
    wheel = tmp_path / "sentinel_agent-1.0.0-py3-none-any.whl"
    wheel.write_bytes(b"approved")
    (tmp_path / "approved.json").write_text(json.dumps({"1.0.0": hashlib.sha256(wheel.read_bytes()).hexdigest()}))
    wheel.write_bytes(b"changed")
    with pytest.raises(ValueError):
        fleet.stage_upgrade(tmp_path, "1.0.0")
    assert not (tmp_path / "ready").exists()
    wheel.write_bytes(b"approved")
    beats = iter([{"command": {"action": "upgrade", "version": "1.0.0"}, "config": {"paused": True}},
                  {"config": {"scan_interval": 5}}, {"config": {"scan_interval": 5}},
                  {"command": {"action": "remove"}}])
    calls, waits = [], []
    monkeypatch.setattr(fleet, "heartbeat", lambda *args: next(beats))
    monkeypatch.setattr(fleet, "upload_scan", lambda *args: calls.append(True))
    monkeypatch.setattr(fleet.time, "sleep", waits.append)
    fleet.run({}, 30, tmp_path / "state", artifact=wheel, releases=tmp_path)
    assert calls == [True] and waits == [30, 5, 5]
    assert (tmp_path / "ready" / wheel.name).read_bytes() == b"approved"


def test_inventory_only_java_and_cloud():
    from sentinel_control.sbom import export
    payload = sample(1, [])
    raw = json.dumps({"target": payload["target"], "acquired_at": payload["acquired_at"],
                      "context": {"cloud_provider": "example", "cloud_region": "west"},
                      "observation": "jvm_loaded_classes",
                      "java_packages": [{"name": "example.jar", "version": "1",
                                         "files": [{"file": "example.jar", "sha256": "1"*64,
                                                    "hash_checked": False}]}]}).encode()
    result = analyze.analyze_bytes(raw, analyze.default_feed())
    assert result["inventory"][0]["ecosystem"] == "Java"
    assert not result["findings"] and "pkg:pypi" not in export(result)
    assert any(e["type"] == "IN_REGION" and not e["observed"] for e in result["graph"]["edges"])
    with pytest.raises(ValueError):
        analyze.analyze_bytes(raw, {}, online=True)


def test_expired_job_cannot_publish(tmp_path):
    db = Store(str(tmp_path / "test.db"))
    agent, _ = db.enroll("host", "1")
    db.add_result(agent, {"capture_json": json.dumps(sample(1, []))})
    job = operations.enqueue(db, "owner", agent, 1)
    db._db.execute("UPDATE analysis_jobs SET claim='stale',lease=0,status='running'")
    db._db.commit()
    assert operations.work(db)
    with pytest.raises(ValueError):
        db.save_report("owner", "late", {}, claim="stale")
    assert operations.job_status(db, "other", job) is None
    assert len(db.list_reports("owner")) == 1


def test_concurrent_local_workers(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    path = str(tmp_path / "local.db")
    db = Store(path)
    agent, _ = db.enroll("host", "1")
    db.add_result(agent, {"capture_json": json.dumps(sample(1, ["widget"]))})
    jobs = [operations.enqueue(db, "owner", agent, 1) for _ in range(20)]

    def drain(_):
        worker = Store(path)
        while operations.work(worker):
            pass

    with ThreadPoolExecutor(4) as pool:
        list(pool.map(drain, range(4)))
    ids = {operations.job_status(db, "owner", job)["report_id"] for job in jobs}
    assert len(ids) == len(jobs) and ids == {r["id"] for r in db.list_reports("owner")}
