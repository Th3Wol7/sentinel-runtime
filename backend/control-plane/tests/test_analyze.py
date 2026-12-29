"""Server-side capture analysis: version-aware correlation, live online matching,
reachability from a source archive, and the endpoints."""
import io
import json
import zipfile

from sentinel_control import analyze, feeds
from sentinel_control.server import create_app
from sentinel_control.store import Store

FEED = {"PyPI": {"pyyaml": [
    {"id": "CVE-2020-14343", "fixed": "5.4", "severity": "CRITICAL", "epss": 0.78, "kev": True, "functions": ["yaml.load"]},
]}}
RECOVERED = {"distributions": ["pyyaml", "not-in-feed"], "python_top_level": ["yaml"], "versions": {"pyyaml": "5.3"}}

REACHES = "import yaml\ndef run():\n    return yaml.load(open('c').read())\nrun()\n"
NEVER = "import yaml\ndef d(x):\n    return yaml.safe_dump(x)\nd({})\n"


def test_correlation_uses_recovered_version():
    out = analyze.findings_from_recovered(RECOVERED, FEED)
    assert len(out) == 1
    f = out[0]
    assert f["cve"] == "CVE-2020-14343" and f["version"] == "5.3" and f["loaded"] is True
    assert f["reachable"] is None  # no source -> unknown


def test_reachability_from_source(tmp_path):
    (tmp_path / "app.py").write_text(REACHES)
    out = analyze.findings_from_recovered(RECOVERED, FEED, source_dir=str(tmp_path))
    assert out[0]["reachable"] is True
    assert out[0]["evidence"][-1] == "yaml.load"
    assert out[0]["risk"] >= 90  # reachable + loaded + KEV + exposed


def test_unreachable_source_deprioritises(tmp_path):
    (tmp_path / "app.py").write_text(NEVER)
    out = analyze.findings_from_recovered(RECOVERED, FEED, source_dir=str(tmp_path))
    assert out[0]["reachable"] is False


def test_online_uses_the_live_matcher(monkeypatch):
    from sentinel_agent import vulns

    calls = []

    def fake_online(dist, ver):
        calls.append((dist, ver))
        return [{"id": "CVE-ONLINE", "severity": "HIGH", "epss": 0.5, "kev": False}] if dist == "pyyaml" else []

    monkeypatch.setattr(vulns, "match_online", fake_online)
    out = analyze.findings_from_recovered(RECOVERED, FEED, online=True)
    assert any(f["cve"] == "CVE-ONLINE" for f in out)
    assert ("pyyaml", "5.3") in calls  # queried OSV with the recovered version


def test_extract_source_handles_zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("app.py", REACHES)
    path = analyze.extract_source(buf.getvalue(), "app.zip")
    import os
    assert os.path.isfile(os.path.join(path, "app.py"))


def test_feeds_probe_injectable():
    assert feeds.probe(prober=lambda u: "osv" in u) == {"osv": True, "epss": False, "kev": False}


def _app():
    store = Store()
    store.create_user("ada", "pw", "admin")
    return create_app(store, "root-tok", "enroll"), store


def test_analyze_endpoint_with_source_computes_reachability():
    app, _ = _app()
    client = app.test_client()
    src = io.BytesIO()
    with zipfile.ZipFile(src, "w") as z:
        z.writestr("app.py", REACHES)
    src.seek(0)
    data = {
        "file": (io.BytesIO(json.dumps(RECOVERED).encode()), "recovered.json"),
        "source": (src, "app.zip"),
    }
    resp = client.post("/v1/analyze", data=data, content_type="multipart/form-data",
                       headers={"Authorization": "Bearer root-tok"})
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["reachability"] is True
    assert body["findings"][0]["reachable"] is True and body["findings"][0]["version"] == "5.3"


def test_analyze_requires_auth_and_a_file():
    app, _ = _app()
    client = app.test_client()
    assert client.post("/v1/analyze").status_code == 401
    assert client.post("/v1/analyze", headers={"Authorization": "Bearer root-tok"}).status_code == 400


def test_private_history_survives_restart(tmp_path):
    path = str(tmp_path / "history.db")
    store = Store(path)
    store.create_user("ada", "pw", "viewer")
    client = create_app(store, "root-tok", "enroll").test_client()

    def login():
        token = client.post("/v1/login", json={"username": "ada", "password": "pw"}).get_json()["token"]
        return {"Authorization": f"Bearer {token}"}

    owner = login()
    results = []
    for name in ("first.json", "second.json"):
        data = {"file": (io.BytesIO(json.dumps(RECOVERED).encode()), name)}
        results.append(client.post("/v1/analyze", data=data, headers=owner).get_json())

    store = Store(path)
    client = create_app(store, "root-tok", "enroll").test_client()
    owner = login()
    other = {"Authorization": "Bearer root-tok"}
    url = "/v1/reports"
    assert client.get(url).status_code == 401
    rows = client.get(url, headers=owner).get_json()["reports"]
    assert [r["id"] for r in rows] == [r["id"] for r in reversed(results)]
    assert rows[0]["components"] == 2 and rows[0]["findings"] == 1
    assert rows[0]["name"] == "second.json" and "payload" not in rows[0]
    assert client.get(url, headers=other).get_json()["reports"] == []
    detail = url + "/" + rows[1]["id"]
    assert client.get(detail, headers=other).status_code == 404
    assert client.get(detail + "/cyclonedx").status_code == 401
    assert client.get(detail + "/cyclonedx", headers=other).status_code == 404
    bom = client.get(detail + "/cyclonedx", headers=owner)
    assert bom.mimetype == "application/vnd.cyclonedx+json"
    assert len(bom.get_json()["components"]) == 2
    assert client.delete(detail, headers=other).status_code == 404
    assert client.get(detail, headers=owner).get_json() == results[0]
    assert client.delete(detail, headers=owner).status_code == 200
    assert client.get(detail, headers=owner).status_code == 404
    store.delete_user("ada")
    store.create_user("ada", "pw", "viewer")
    assert client.get(url, headers=login()).get_json()["reports"] == []


def test_feeds_endpoint_returns_all_three():
    app, _ = _app()
    assert set(app.test_client().get("/v1/feeds").get_json()) == {"osv", "epss", "kev"}
