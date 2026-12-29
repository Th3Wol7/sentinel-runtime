import subprocess
import sys
import io
import json

import pytest

from sentinel_agent import vulns
from sentinel_control import analyze, operations, replay, sync
from sentinel_control.server import create_app
from sentinel_control.store import Store


def artifact(version="1"):
    return json.dumps(dict(target=dict(system="host", pid=12, process="orders"),
                           acquired_at="2026-04-01T00:00:00Z", inventory=True,
                           versions={"widget": version}, distributions=["widget"],
                           python_top_level=["widget"])).encode()


def test_snapshot_pinned_across_rotation(tmp_path, monkeypatch):
    db = Store(str(tmp_path / "fleet"))
    raw = artifact()
    agent, _ = db.enroll("test", "1")
    db.add_result(agent, {"capture_json": raw.decode()})
    monkeypatch.setattr(vulns, "match_online", lambda n, v: [{"id": "TEST-1", "severity": "CRITICAL"}])
    first = sync.refresh(db, [json.loads(raw)])
    client = create_app(db, "root-token", "enroll").test_client()
    report = client.post("/v1/analyze", headers={"Authorization": "Bearer root-token"},
                         data={"file": (io.BytesIO(raw), "orders.json")}).get_json()
    assert report["metadata"]["configuration"]["feed_hash"] == sync.digest(first)
    assert report["findings"][0]["cve"] == "TEST-1"
    replay.verify(report, raw, feed=first)
    assert analyze.analyze_bytes(artifact("2"), first)["metadata"]["advisory_coverage"] == "none"
    job = operations.enqueue(db, "root", agent, 1)
    monkeypatch.setattr(vulns, "match_online", lambda n, v: [])
    second = sync.refresh(db, [json.loads(raw)])
    assert operations.work(Store(str(tmp_path / "fleet")))
    rid = operations.job_status(db, "root", job)["report_id"]
    queued = db.get_report("root", rid)
    assert queued["findings"] == report["findings"]
    assert not analyze.analyze_bytes(raw, second)["findings"]

    def offline(*args):
        raise OSError("offline")

    monkeypatch.setattr(vulns, "match_online", offline)
    with pytest.raises(OSError):
        sync.refresh(db, [json.loads(raw)])
    assert sync.current(db) == second


def test_profile_new_threads_only():
    subprocess.run([sys.executable, "-B", "-c", """
import fractions
import threading
from sentinel_agent import capture

def main():
    def run():
        thread = threading.Thread(target=lambda: fractions.Fraction(1, 3))
        thread.start()
        thread.join()

    before = threading.getprofile()
    recorded = capture.snapshot(run)
    assert "fractions.Fraction.__new__" in recorded["executed"]
    assert threading.getprofile() is before
    assert recorded["execution_coverage"]["threads_observed"] >= 2
    assert capture.snapshot()["execution_coverage"]["scope"] == "inventory only"
main()
"""], check=True)


def test_production_ingestion_and_recovery(tmp_path, monkeypatch):
    import secrets
    from sentinel_agent import receipt
    from sentinel_control import cli

    monkeypatch.setenv("SENTINEL_PRODUCTION", "1")
    with pytest.raises(SystemExit):
        cli.main(["--host", "0.0.0.0"])
    path = str(tmp_path / "store")
    db = Store(path)
    agent, token = db.enroll("worker", "1")
    key = secrets.token_hex()
    for name, value in (("SENTINEL_SIGNING_KEY", key), ("SENTINEL_AGENT_KEYS", json.dumps({agent: key}))):
        (tmp_path / name).write_text(value)
        monkeypatch.setenv(name, str(tmp_path / name))
    app = create_app(db, "root-token", "enroll")
    client = app.test_client()
    admin = {"Authorization": "Bearer root-token"}
    viewer = {"Authorization": "Bearer " + db.create_session("member", "viewer")}
    assert client.get("/v1/agents", headers=viewer).status_code == 403
    assert client.get("/readyz").status_code == 503
    raw = artifact()
    monkeypatch.setattr(vulns, "match_online", lambda *args: [{"id": "TEST-1", "severity": "HIGH"}])
    feed = sync.refresh(db, [json.loads(raw)])
    assert client.get("/readyz").status_code == 200
    route = "/v1/agents/" + agent
    payload = dict(capture_json=raw.decode(), evidence_hash=sync.digest(raw),
                   target=json.loads(raw)["target"], acquired_at=json.loads(raw)["acquired_at"])

    def upload():
        return client.post(route + "/results", json=payload, headers={"Authorization": "Bearer " + token})

    assert upload().status_code == 400
    payload["collector_receipt"] = receipt.issue(agent, sync.digest(raw), payload["target"])
    payload["collector_receipt"]["binding"] = "changed"
    assert upload().status_code == 400
    assert not db.get_results(agent)
    payload["collector_receipt"] = receipt.issue(agent, sync.digest(raw), payload["target"])
    assert upload().status_code == 202
    job = client.post(route + "/captures/1/jobs", headers=admin).get_json()["id"]
    assert operations.work(Store(path))
    db = Store(path)
    rid = operations.job_status(db, "root", job)["report_id"]
    queued = db.get_report("root", rid)
    replay.verify(queued, raw, feed=feed)
    assert any(e["type"] == "RELAYED_CAPTURE" for e in queued["graph"]["edges"])
    assert queued["findings"][0]["provenance"]["collector_receipt"]["agent"] == agent
    direct = client.post("/v1/analyze", headers=viewer, data={"file": (io.BytesIO(raw), "fixture.json")})
    assert direct.status_code == 200
    assert "collector_receipt" not in direct.get_json()["metadata"]
    app.config["MAX_CONTENT_LENGTH"] = 50
    assert client.post("/v1/analyze", headers=viewer,
                       data={"file": (io.BytesIO(raw), "fixture.json")}).status_code == 413
    monkeypatch.setenv("SENTINEL_FEED_MAX_AGE", "0")
    assert client.get("/readyz").status_code == 503
    assert client.post(route + "/captures/1/jobs", headers=admin).status_code == 503
    assert db.get_report("root", rid) == queued


def test_archive_limits_and_pagination(monkeypatch):
    import zipfile
    payload = io.BytesIO()
    with zipfile.ZipFile(payload, "w") as archive:
        for i in range(4097):
            archive.writestr(str(i), "")
    with pytest.raises(ValueError, match="Invalid source archive"):
        analyze.extract_source(payload.getvalue(), "archive.zip")
    pages = iter([{"next_page_token": "next"}, {"vulns": [{"id": "TEST-2"}]}])

    def fetch(req, timeout):
        return io.BytesIO(json.dumps(next(pages)).encode())

    monkeypatch.setattr(vulns.urllib.request, "urlopen", fetch)
    assert vulns.match_online("fixture", "1")[0]["id"] == "TEST-2"


def test_priority_benchmark_tracks_errors(tmp_path):
    from pathlib import Path
    import runpy
    check = runpy.run_path(str(Path(__file__).resolve().parents[3] / "sentinel-validation/risk_validation.py"))
    cases = []
    # Fixed policy controls include a missed escalation and an over-escalation.
    for i, (severity, loaded, kev, urgent, expected) in enumerate([
        ("CRITICAL", True, False, True, 70),
        ("HIGH", False, False, False, 30),
        ("LOW", False, True, True, 15),
        ("HIGH", True, False, True, 60),
        ("CRITICAL", True, False, False, 70),
        ("LOW", False, False, False, 5),
    ]):
        root = tmp_path / str(i)
        root.mkdir()
        sample = json.loads(artifact())
        sample["target"]["pid"] += i
        if not loaded:
            sample["python_top_level"] = []
        raw = json.dumps(sample).encode()
        feed = {"PyPI": {"widget": [{"id": "TEST", "fixed": "2", "severity": severity, "kev": kev}]}}
        result = analyze.analyze_bytes(raw, feed)
        row = result["findings"][0]
        assert row["risk"] == expected
        (root / "report.json").write_text(json.dumps(result))
        (root / "feed.json").write_text(json.dumps(feed))
        (root / "capture.json").write_bytes(raw)
        label = dict(urgent=urgent, supported=True, reason="Synthetic regression control")
        cases.append(dict(bundle=root.name, reviewer="fixture", labels={row["finding_id"]: label}))
    manifest = tmp_path / "cases.json"
    manifest.write_text(json.dumps(cases))
    metrics = check["evaluate"](check["reviewed"](manifest))
    assert metrics["runtime"]["fp"] == metrics["runtime"]["fn"] == 1
    assert metrics["severity_only"]["fp"] == 2
    assert metrics["runtime"]["precision"] == 2 / 3
    assert metrics["confidence_support"][60] == {"count": 6, "observed": 1}
    (root / "capture.json").write_bytes(b"{}")
    with pytest.raises(ValueError, match="matching artifact"):
        check["evaluate"](check["reviewed"](manifest))
