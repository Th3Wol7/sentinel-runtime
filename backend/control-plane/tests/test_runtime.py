import io
import json
import os
import shutil
from pathlib import Path
import venv

import pytest

from sentinel_control import analyze, replay, runtime, sbom
from sentinel_control.server import create_app
from sentinel_control.store import Store


def build(*packages):
    return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                       "components": [{"name": name, "type": "library", "version": version,
                                       "purl": f"pkg:pypi/{name}@{version}"} for name, version in packages]}).encode()


def test_build_comparison_persists_and_replays():
    raw = json.dumps({"target": {"system": "test", "pid": 1, "process": "web"},
                      "acquired_at": "2026-01-02T00:00:00Z", "inventory": True,
                      "versions": {"Demo_Pkg": "1", "pyyaml": "5.3", "extra": "7", "two": "2"}}).encode()
    baseline = build(("demo-pkg", "1"), ("pyyaml", "5.4"), ("gone", "3"), ("two", "1"), ("two", "2"))
    client = create_app(Store(), "test", "enroll").test_client()
    headers = {"Authorization": "Bearer test"}

    def submit(data):
        return client.post("/v1/analyze", headers=headers, data={
            "file": (io.BytesIO(raw), "app.json"), "build": (io.BytesIO(data), "build.cdx.json")})

    for invalid in (b"{}", b"bad", build(), baseline.replace(b"pypi/", b"npm/"),
                    baseline.replace(b"pyyaml@5.4", b"pyyaml@6.0")):
        assert submit(invalid).status_code == 400
    report = submit(baseline).get_json()
    assert report == client.get("/v1/reports/" + report["id"], headers=headers).get_json()
    assert {c["name"]: c["status"] for c in report["comparison"]["components"]} == {
        "demo-pkg": "matched", "pyyaml": "version_changed", "gone": "build_only",
        "extra": "runtime_only", "two": "uncertain"}
    assert replay.verify(report, raw, build=baseline)
    assert report["comparison"]["build_hash"] in sbom.export(report)
    with pytest.raises(ValueError):
        replay.verify(report, raw, build=baseline + b" ")


def test_script_observation_and_verification(tmp_path, monkeypatch):
    env = tmp_path / "target"
    venv.EnvBuilder(with_pip=False).create(env)
    python = env / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    stale = tmp_path / "collector"
    (stale / "collector-1.dist-info").mkdir(parents=True)
    (stale / "collector-1.dist-info/METADATA").write_text("Name: collector\nVersion: 1\n")
    monkeypatch.setenv("PYTHONPATH", str(stale))
    dist = tmp_path / "pyyaml-5.3.dist-info"
    dist.mkdir()
    (dist / "METADATA").write_text("Name: PyYAML\nVersion: 5.3\n")
    (dist / "RECORD").write_text("yaml.py,,\n")
    (tmp_path / "yaml.py").write_text("def load(): pass\ndef full_load(): pass\n")
    script = tmp_path / "client.py"
    script.write_text("import sys,importlib\nassert sys.argv[1]=='arg'\n"
                      "yaml=importlib.import_module('yaml')\nyaml.load()\nyaml.full_load()\n"
                      "sys.modules['yaml.alias']=sys.modules['os']\n")
    baseline = tmp_path / "build.json"
    baseline.write_bytes(build(("pyyaml", "5.3")))
    out = tmp_path / "output"
    args = ["run", "--python", str(python), "--build", str(baseline), "--out", str(out), str(script), "arg"]
    assert runtime.main(args) == 0
    report = json.loads((out / "report.json").read_bytes())
    item, = [c for c in report["inventory"] if c["kind"] == "distribution"]
    assert item["name"] == "pyyaml" and item["loaded"] and item["dynamic_imports"] == ["yaml"]
    assert item["files"]["yaml"][0]["file"] == "yaml.py"
    assert report["metadata"]["target"]["pid"] != os.getpid()
    finding, = report["findings"]
    assert finding["observed_calls"] == ["yaml.full_load", "yaml.load"]
    assert finding["priority"] == "Fix before deployment"
    assert runtime.main(["verify", str(out)]) == 0
    (out / "runtime.cdx.json").write_bytes(b"{}")
    with pytest.raises(SystemExit):
        runtime.main(["verify", str(out)])
    with pytest.raises(SystemExit):
        runtime.main(args)
    for i, record in enumerate(("elsewhere/yaml.py,,\n", "yaml.py,sha256=incorrect,1\n")):
        (dist / "RECORD").write_text(record)
        args[6] = str(tmp_path / f"unresolved{i}")
        assert runtime.main(args) == 0
        report = json.loads((Path(args[6]) / "report.json").read_bytes())
        assert not report["findings"][0]["executed"] and not report["findings"][0]["loaded"]
        assert any(c["kind"] == "module" and c["name"] == "yaml" for c in report["inventory"])
    args[6] = str(tmp_path / "failed")
    script.write_text("raise SystemExit(9)")
    assert runtime.main(args) == 9 and not Path(args[6]).exists()


def test_online_requires_advisory_identity_for_symbols(monkeypatch):
    monkeypatch.setattr(analyze.intelligence.epss, "fetch", lambda _: {})
    monkeypatch.setattr(analyze.intelligence.kev, "fetch", lambda: set())
    raw = json.dumps({"target": {"system": "test", "pid": 1, "process": "web"},
                      "acquired_at": "2026-01-02T00:00:00Z", "executed": ["yaml.load"],
                      "versions": {"pyyaml": "5.3"}}).encode()
    rules = [{"id": "GHSA-first", "aliases": ["CVE-2020-14343"]}, {"id": "GHSA-second"}]
    monkeypatch.setattr(analyze.vulns, "match_online", lambda *args: rules)
    report = analyze.analyze_bytes(raw, analyze.default_feed(), online=True)
    assert [f["observed_calls"] for f in report["findings"]] == [["yaml.load"], []]
    monkeypatch.setattr(analyze.vulns, "match_online", lambda *args: pytest.fail("live query"))
    assert replay.verify(report, raw)


def test_process_lifetime_and_container(monkeypatch):
    from sentinel_agent import capture

    monkeypatch.setenv("SENTINEL_CONTAINER_ID", "before")
    initial = capture._target()
    assert initial == capture._target()
    if os.name == "nt" or Path("/proc/self/stat").exists():
        assert initial["started_at"]
    monkeypatch.setenv("SENTINEL_CONTAINER_ID", "after")
    assert capture._target()["instance_id"] != initial["instance_id"]
    monkeypatch.setenv("SENTINEL_CONTAINER_ID", "before")
    monkeypatch.setattr(capture, "_PROCESS_TOKEN", "new interpreter at reused PID")
    restarted = capture._target()
    assert restarted["pid"] == initial["pid"] and restarted["instance_id"] != initial["instance_id"]
    raw = {"versions": {"example": "2"}, "target": initial, "acquired_at": "2001-01-01T00:00:00Z"}
    if initial["started_at"]:
        with pytest.raises(ValueError, match="start time"):
            analyze.analyze_bytes(json.dumps(raw).encode(), analyze.default_feed())


def test_advisory_coverage_and_pep440():
    rule = {"id": "DEMO", "introduced": "1.1.dev1", "fixed": "1.1", "severity": "HIGH"}
    feed = {"PyPI": {"Test__Package": [rule], "test.package": [rule]}}
    for version, expected in [("1.0", "no_match"), ("1.1.dev1", "matched"), ("1.1rc1", "matched"),
                              ("1.1.0", "no_match"), ("1.1.post1", "no_match"),
                              ("1.1rc1+vendor", "unchecked"), ("1.0-1ubuntu2", "unchecked"), ("", "unchecked")]:
        raw = json.dumps({"versions": {"test-package": version}}).encode()
        report = analyze.analyze_bytes(raw, feed)
        assert report["inventory"][0]["correlation"] == expected
        assert len(report["findings"]) == int(expected == "matched")
    empty = analyze.analyze_bytes(b'{"versions":{"test-package":"1.1rc1"}}', {"PyPI": {}})
    assert empty["inventory"][0]["unchecked_reason"] == "no package rules"
    assert empty["metadata"]["advisory_coverage"] == "none"
    assert "no package rules" in sbom.export(empty)


@pytest.mark.skipif(not shutil.which("node"), reason="Node.js required")
def test_commonjs_late_load(tmp_path):
    for name in ("@team/late", "idle"):
        package = tmp_path / "node_modules" / name
        package.mkdir(parents=True)
        (package / "package.json").write_text(json.dumps({"name": name, "version": "1.0.1"}))
        (package / "index.js").write_text("module.exports = 42;")
    script = tmp_path / "app.cjs"
    script.write_text("if(require.cache[require.resolve('@team/late')]) throw Error();"
                      "setImmediate(() => { if(require('@team/late') !== 42) throw Error(); });")
    out = tmp_path / "run"
    assert runtime.main(["run", "--node", "--out", str(out), str(script)]) == 0
    assert runtime.main(["verify", str(out)]) == 0
    row, = json.loads((out / "report.json").read_bytes())["inventory"]
    assert row["name"] == "@team/late" and row["loaded"] and not row["executed"]
    assert row["correlation"] == "unchecked" and row["files"]["@team/late"][0]["sha256"]
    component, = json.loads((out / "runtime.cdx.json").read_bytes())["components"]
    assert component["purl"] == "pkg:npm/%40team/late@1.0.1"
    raw = (out / "capture.json").read_bytes()
    client = create_app(Store(), "test", "enroll").test_client()
    headers = {"Authorization": "Bearer test"}
    response = client.post("/v1/analyze", headers=headers, data={"file": (io.BytesIO(raw), "capture.json")})
    assert response.status_code == 200
    url = "/v1/reports/" + response.get_json()["id"]
    assert client.get(url, headers=headers).get_json()["inventory"] == [row]
    assert json.loads(client.get(url + "/cyclonedx", headers=headers).data)["components"] == [component]
    with pytest.raises(ValueError, match="inventory only"):
        analyze.analyze_bytes(raw, analyze.default_feed(), online=True)


def test_expired_bundle_preserves_evidence(tmp_path):
    raw = tmp_path / "old.json"
    raw.write_text(json.dumps({"target": {"pid": 7, "system": "test", "process": "worker"},
                               "versions": {"requests": "2.32.0"}, "acquired_at": "2000-01-01T00:00:00Z"}))
    out = tmp_path / "output"
    assert runtime.main(["analyze", "--out", str(out), str(raw)]) == 0
    assert runtime.main(["verify", str(out)]) == 0
    with pytest.raises(SystemExit):
        runtime.main(["verify", "--max-age", "60", str(out)])


def test_fleet_retry_does_not_refresh_capture_time(tmp_path, monkeypatch):
    import socket
    from sentinel_agent import fleet

    stamp = "2000-01-01T00:00:00Z"
    raw = tmp_path / "relay.json"
    raw.write_text(json.dumps({"target": {"pid": os.getpid() + 1, "process": "app", "system": socket.gethostname()},
                               "distributions": [], "python_top_level": [], "acquired_at": stamp}))
    sent = []
    monkeypatch.setattr(fleet, "_request", lambda *args: sent.append(args[-1]))
    for _ in range(2):
        fleet.upload_scan({"token": "test", "agent_id": "1", "server": "test"}, raw)
    assert sent[0] == sent[1] and sent[0]["acquired_at"] == stamp
