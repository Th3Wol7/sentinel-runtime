from threading import Event
import time

from sentinel_control import installed_scan as scan


def app(name="Docker Desktop", publisher="Docker Inc.", version="4.40.0", running=False):
    return dict(name=name, publisher=publisher, version=version, running=[{"pid": 1}] if running else [],
                source="Machine", key=name, kind="Desktop")


def test_running_first_preserves_versions_publishers_and_proof():
    rows = scan.prepare([app(), app(version="4.44.3"), app(publisher="Other"),
                         app(version=""), app(running=True)])
    assert len(rows) == 4
    assert rows[0]["running"] == [{"pid": 1}]
    assert rows[0]["action"] == "Update"
    assert rows[0]["ids"] == ["CVE-2025-9074"]
    assert all(row["action"] == "Unchecked" for row in rows[1:])


def test_online_only_checks_unique_supported_catalog_matches(monkeypatch):
    calls = []
    def lookup(cpe):
        calls.append(cpe)
        return dict(items=["CVE-2026-1234"], partial=True)
    monkeypatch.setattr(scan.local_nvd, "vulnerabilities", lookup)
    monkeypatch.setattr(scan.local_nvd, "catalog", lambda *_: dict(items=["x", "y"], partial=False))
    job = scan.InstalledScan()
    job.rows = scan.prepare([app(version="5.0"), app(version="5.0"), app(publisher="Other")])
    job.check(0)
    assert len(calls) == 1
    assert job.rows[0]["action"] == "Review"
    assert "partial" in job.rows[0]["reason"]
    assert job.rows[1]["action"] == "Unchecked"


def test_outage_preserves_local_evidence_and_stop_skips_requests(monkeypatch):
    job = scan.InstalledScan()
    job.rows = scan.prepare([app(), app(version="5.0")])
    calls = []
    def fail(cpe):
        calls.append(cpe)
        raise OSError
    monkeypatch.setattr(scan.local_nvd, "vulnerabilities", fail)
    job.check(0)
    assert job.rows[0]["ids"] == ["CVE-2025-9074"]
    assert "unavailable" in job.rows[1]["reason"]
    job.stop.set()
    job.check(0)
    assert len(calls) == 2
    assert job.state == "Stopped"


def test_exact_catalog_and_platform_only(monkeypatch):
    row = app("Example", "Acme Inc.", "1.2")
    cpe = "cpe:2.3:a:acme:example:1.2:*:*:*:*:windows:*:*"
    assert scan.matches(cpe, row)
    for field, value in (("acme", "other"), ("example", "examples"), ("windows", "linux"), ("1.2", "1.20")):
        assert not scan.matches(cpe.replace(field, value), row)
    monkeypatch.setattr(scan.local_nvd, "catalog", lambda *_: dict(items=[cpe], partial=False))
    monkeypatch.setattr(scan.local_nvd, "vulnerabilities", lambda *_: dict(items=[], partial=False))
    assert scan.resolve(scan.prepare([row])[0], lambda: None)["action"] == "No matches"


def test_local_snapshot_prioritizes_running_and_retains_warnings(monkeypatch):
    apps = [app(), app("Example", "Acme", "1.2", running=True)]
    monkeypatch.setattr(scan.local_windows, "inventory", lambda: dict(apps=apps, warnings=["partial"]))
    job = scan.InstalledScan()
    result = job.request("start")
    assert result["done"] == 2 and result["state"] == "Finished" and not result["online"]
    assert result["warnings"] == ["partial"]
    assert result["rows"][0]["name"] == "Example"
    assert job.request("status") == result


def test_inflight_stop_keeps_finished_rows_and_does_not_restart(monkeypatch):
    entered, release = Event(), Event()
    calls = []

    def lookup(cpe):
        calls.append(cpe)
        entered.set()
        assert release.wait(5)
        return dict(items=["CVE-2026-1234"], partial=False)

    apps = [app(version="6.0"), app(version="5.0", running=True)]
    monkeypatch.setattr(scan.local_windows, "inventory", lambda: dict(apps=apps, warnings=[]))
    monkeypatch.setattr(scan.local_nvd, "vulnerabilities", lookup)
    job = scan.InstalledScan()
    first = job.request("start", True)
    assert entered.wait(5)
    assert job.request("start") == first
    job.request("stop")
    release.set()
    for _ in range(100):
        result = job.request("status")
        if result["state"] != "Scanning":
            break
        time.sleep(0.01)
    assert result["state"] == "Stopped" and result["done"] == 1
    assert len(calls) == 1 and ":5.0:" in calls[0]
    assert [row["action"] for row in result["rows"]] == ["Review", "Unchecked"]
