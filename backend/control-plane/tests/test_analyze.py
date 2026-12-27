"""Server-side capture analysis + live feed probe."""
import io
import json

from sentinel_control import analyze, feeds
from sentinel_control.server import create_app
from sentinel_control.store import Store

FEED = {"PyPI": {"pyyaml": [
    {"id": "CVE-2020-14343", "fixed": "5.4", "severity": "CRITICAL", "epss": 0.78, "kev": True, "functions": ["yaml.load"]},
]}}


def test_findings_from_recovered_correlates_loaded_deps():
    rec = {"distributions": ["pyyaml", "not-in-feed"], "python_top_level": ["yaml"]}
    out = analyze.findings_from_recovered(rec, FEED)
    assert len(out) == 1
    f = out[0]
    assert f["cve"] == "CVE-2020-14343" and f["loaded"] is True and f["reachable"] is None
    assert f["kev"] is True and f["risk"] > 0


def test_analyze_bytes_dispatches_by_shape():
    # already-findings report -> passthrough
    report = [{"distribution": "x", "version": "1", "cve": "CVE-1", "loaded": True, "risk": 50}]
    assert analyze.analyze_bytes(json.dumps(report).encode(), FEED)["mode"] == "report"
    # parser recovery object -> correlated
    rec = {"distributions": ["pyyaml"], "python_top_level": ["yaml"]}
    r = analyze.analyze_bytes(json.dumps(rec).encode(), FEED)
    assert r["mode"] == "recovered" and r["findings"][0]["cve"] == "CVE-2020-14343"
    # bare module snapshot -> correlated
    assert analyze.analyze_bytes(json.dumps(["pyyaml"]).encode(), FEED)["mode"] == "snapshot"


def test_analyze_bytes_runs_parser_for_binary_artifact():
    captured = {}

    def fake_runner(path):
        captured["path"] = path
        return {"distributions": ["pyyaml"], "python_top_level": ["yaml"]}

    r = analyze.analyze_bytes(b"\x7fELF...not-json...", FEED, filename="core.dump", runner=fake_runner)
    assert r["mode"] == "capture" and r["findings"][0]["cve"] == "CVE-2020-14343"
    assert captured["path"].endswith(".dump")  # wrote a temp file and ran the parser on it


def test_feeds_probe_injectable():
    out = feeds.probe(prober=lambda url: "osv" in url)
    assert out == {"osv": True, "epss": False, "kev": False}


def _app():
    store = Store()
    store.create_user("ada", "pw", "admin")
    return create_app(store, "root-tok", "enroll"), store


def test_analyze_endpoint_returns_findings():
    app, _ = _app()
    client = app.test_client()
    rec = {"distributions": ["pyyaml"], "python_top_level": ["yaml"]}
    data = {"file": (io.BytesIO(json.dumps(rec).encode()), "recovered.json")}
    resp = client.post("/v1/analyze", data=data, content_type="multipart/form-data",
                       headers={"Authorization": "Bearer root-tok"})
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["mode"] == "recovered" and any(f["cve"] for f in body["findings"])


def test_analyze_requires_auth_and_a_file():
    app, _ = _app()
    client = app.test_client()
    assert client.post("/v1/analyze").status_code == 401  # no token
    resp = client.post("/v1/analyze", headers={"Authorization": "Bearer root-tok"})
    assert resp.status_code == 400  # authenticated but no file


def test_feeds_endpoint_returns_all_three():
    app, _ = _app()
    body = app.test_client().get("/v1/feeds").get_json()
    assert set(body) == {"osv", "epss", "kev"}
