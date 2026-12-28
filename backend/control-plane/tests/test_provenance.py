import copy
import io
import json
import os
import socket
import zipfile

import pytest
from sentinel_agent import fleet
from sentinel_control import analyze, replay
from sentinel_control.server import create_app
from sentinel_control.store import Store

TARGET = {"system": "fixture", "process": "orders", "pid": 20}
RAW = json.dumps({"target": TARGET, "versions": {"pyyaml": "5.3"}, "distributions": ["pyyaml"],
                  "python_top_level": ["yaml"], "acquired_at": "2026-01-02T00:00:00Z"}).encode()


def test_saved_report_replay_and_tampering():
    source = io.BytesIO()
    with zipfile.ZipFile(source, "w") as z:
        z.writestr("main.py", "import yaml\nyaml.load('fixture')")
    client = create_app(Store(), "test-token", "enroll").test_client()
    headers = {"Authorization": "Bearer test-token"}
    raw = source.getvalue()
    result = client.post("/v1/analyze", headers=headers, data={
        "file": (io.BytesIO(RAW), "app.json"), "source": (io.BytesIO(raw), "src.zip")}).get_json()
    saved = client.get("/v1/reports/" + result["id"], headers=headers).get_json()
    assert saved == result
    assert saved["findings"][0]["states"]["reachable"] == "inferred"
    assert saved["findings"][0]["states"]["executed"] is None
    assert replay.verify(saved, RAW, raw)
    bad_graph = copy.deepcopy(saved)
    bad_graph["graph"]["edges"][0]["confidence"] = 100
    with pytest.raises(ValueError):
        replay.verify(bad_graph, RAW, raw)
    altered = copy.deepcopy(saved)
    altered["findings"][0]["risk"] = 0
    for report, artifact, code in [(altered, RAW, raw), (saved, RAW + b" ", raw), (saved, RAW, None)]:
        with pytest.raises(ValueError):
            replay.verify(report, artifact, code)


def test_execution_needs_evidence_and_versions():
    rec = json.loads(RAW)
    rec["python_top_level"] = []
    row = analyze.findings_from_recovered(rec, analyze.default_feed())[0]
    assert row["states"]["loaded"] is None and row["risk_breakdown"]["points"]["loaded"] == 0
    rec["executed"] = ["yaml.load"]
    row = analyze.findings_from_recovered(rec, analyze.default_feed())[0]
    assert row["states"]["executed"] and row["states"]["exploitable"] is None
    rec["versions"] = {}
    assert analyze.findings_from_recovered(rec, analyze.default_feed()) == []
    with pytest.raises(ValueError):
        analyze.findings_from_recovered(rec, {})


def test_artifact_dispatch():
    for header, flag in [(b"\x7fELF", "--core"), (b"MDMP", "--dump"), (b"010-0ff r-xp ", "--maps")]:
        assert analyze.artifact_kind(header).value == flag
    with pytest.raises(ValueError):
        analyze.artifact_kind(b"123")


def test_agent_rejects_self(tmp_path):
    artifact = tmp_path / "snapshot.json"
    artifact.write_text(json.dumps({"target": dict(TARGET, system=socket.gethostname(), pid=os.getpid())}))
    with pytest.raises(ValueError):
        fleet.upload_scan({}, artifact)


def test_unattributed_data_and_imports_cannot_pass_replay():
    raw = b'{"distributions":["pyyaml"],"versions":{"pyyaml":"5.3"}}'
    report = analyze.analyze_bytes(raw, analyze.default_feed())
    assert report == analyze.analyze_bytes(raw, analyze.default_feed())
    assert report["findings"][0]["assessment"] == "unattributed"
    with pytest.raises(ValueError):
        replay.verify(report, raw)
    imported = analyze.analyze_bytes(b'[{"cve":"fake","risk":100}]', analyze.default_feed())
    assert imported["verified"] is False and not imported["findings"]
