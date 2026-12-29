import json

import pytest

from sentinel_control import analyze, replay


def capture(**changes):
    data = {"target": {"system": "fixture", "process": "orders", "pid": 42, "container_id": "c1"},
            "acquired_at": "2026-12-01T12:00:00Z", "context": {"ppid": 10, "pod": "orders", "ports": [8443],
            "root": True, "internet_exposed": None}, "inventory": True, "versions": {"widget": "2", "unused": "1"},
            "python_top_level": ["widget"], "dynamic_imports": ["widget"]}
    return json.dumps({**data, **changes}).encode()


def test_no_advisories_still_produce_a_workload_graph():
    raw = capture()
    report = analyze.analyze_bytes(raw, analyze.default_feed())
    graph = report["graph"]
    assert not report["findings"]
    assert {n["label"] for n in graph["nodes"]} >= {"Application", "Package", "Process", "Container", "Pod", "Port"}
    assert {n["component_ref"] for n in graph["nodes"] if "component_ref" in n} == {r["ref"] for r in report["inventory"]}
    edges = graph["edges"]
    assert {"LOADED", "INSTALLED", "DYNAMIC_IMPORT", "LISTENS_ON", "PARENT_OF", "RUNS_IN"} <= {e["type"] for e in edges}
    assert all(e["evidence_source"] and e["artifact"] == report["metadata"]["evidence_hash"] for e in edges)
    assert all(e["type"] != "INTERNET_EXPOSED" for e in edges)
    assert replay.verify(report, raw, allow_partial=True)
    edges[0]["observed"] = not edges[0]["observed"]
    with pytest.raises(ValueError):
        replay.verify(report, raw, allow_partial=True)


def test_frozen_enrichment_multiple_calls_and_score(monkeypatch):
    raw = capture(versions={"widget": "1"}, executed=["widget.run", "widget.read"])
    intelligence = analyze.intelligence

    def osv(*args):
        return [{"id": "GHSA-widget", "severity": "HIGH", "aliases": ["CVE-2025-12345"],
                 "references": [{"type": "ADVISORY", "url": "https://example.org/widget"}],
                 "functions": ["widget.run", "widget.read"]}]

    monkeypatch.setattr(analyze.vulns, "match_online", osv)
    monkeypatch.setattr(intelligence.epss, "fetch", lambda keys: {keys[0]: .5})
    monkeypatch.setattr(intelligence.kev, "fetch", lambda: {"CVE-2025-12345"})
    report = analyze.analyze_bytes(raw, {}, online=True)
    finding, = report["findings"]
    assert finding["intelligence"]["advisories"] == ["https://example.org/widget"]
    assert finding["risk_breakdown"]["points"]["epss"] == 10 and finding["kev"]
    edges = [e for e in report["graph"]["edges"] if e["type"] == "CALLED"]
    assert len(edges) == 2 and all(e["finding_id"] == finding["finding_id"] for e in edges)
    for obj, name in [(analyze.vulns, "match_online"), (intelligence.epss, "fetch"), (intelligence.kev, "fetch")]:
        monkeypatch.setattr(obj, name, lambda *a: pytest.fail("live call during replay"))
    assert replay.verify(report, raw, feed={})


def test_missing_intelligence_remains_unknown(monkeypatch):
    def unavailable(*args):
        raise OSError("offline")
    monkeypatch.setattr(analyze.intelligence.epss, "fetch", unavailable)
    monkeypatch.setattr(analyze.intelligence.kev, "fetch", unavailable)
    monkeypatch.setattr(analyze.vulns, "match_online", lambda *_: [{"id": "CVE-2025-12345"}])
    report = analyze.analyze_bytes(capture(), {}, online=True)
    assert all(f["kev"] is None and f["epss"] is None for f in report["findings"])
    assert replay.verify(report, capture(), feed={})


def test_workload_directory_is_scoped_and_retries_failures(tmp_path, monkeypatch):
    import os
    import socket
    from sentinel_agent import fleet

    def write(name, pid, system):
        raw = capture(target={"pid": pid, "system": system, "process": name}, distributions=["widget"])
        (tmp_path / (name + ".json")).write_bytes(raw)

    host = socket.gethostname()
    write("orders", os.getpid() + 1, host)
    write("billing", os.getpid() + 2, host)
    write("self", os.getpid(), host)
    write("foreign", os.getpid() + 3, "different-host")
    (tmp_path / "broken.json").write_text("{")
    accepted = []
    beats = iter([{}, {}, {}, {"command": {"action": "remove"}}])
    monkeypatch.setattr(fleet.time, "sleep", lambda _: None)
    monkeypatch.setattr(fleet, "heartbeat", lambda *args: next(beats))

    def send(*args):
        payload = args[-1]
        accepted.append(payload["target"]["process"])
        if len(accepted) == 1:
            raise OSError("try again")

    monkeypatch.setattr(fleet, "_request", send)
    fleet.run({"server": "local", "agent_id": "1", "token": "test"}, 1, tmp_path / "state",
              workload_dir=tmp_path, scan_every=1)
    assert accepted == ["billing", "orders", "billing"]


def test_legacy_graph_replay_and_context_validation():
    raw = capture()
    report = analyze.analyze_bytes(raw, analyze.default_feed(), legacy=True)
    assert report["metadata"]["engine_version"] == "2.3"
    assert replay.verify(report, raw, allow_partial=True)
    for invalid in ({"ports": [True]}, {"ports": ["443"]}, {"ppid": 42}, {"container": "c2"}):
        with pytest.raises(ValueError):
            analyze.analyze_bytes(capture(context=invalid), analyze.default_feed())
