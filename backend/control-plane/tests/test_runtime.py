import io
import json
import os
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
    raw = json.dumps({"target": {"system": "test", "pid": 1, "process": "web"},
                      "acquired_at": "2026-01-02T00:00:00Z", "executed": ["yaml.load"],
                      "versions": {"pyyaml": "5.3"}}).encode()
    rules = [{"id": "GHSA-first", "aliases": ["CVE-2020-14343"]}, {"id": "GHSA-second"}]
    monkeypatch.setattr(analyze.vulns, "match_online", lambda *args: rules)
    report = analyze.analyze_bytes(raw, analyze.default_feed(), online=True)
    assert [f["observed_calls"] for f in report["findings"]] == [["yaml.load"], []]
    monkeypatch.setattr(analyze.vulns, "match_online", lambda *args: pytest.fail("live query"))
    assert replay.verify(report, raw)
