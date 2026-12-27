"""Evidence index, search, and investigation notes — no network."""
from sentinel_control import ingest
from sentinel_control.store import Store


def test_mappers_turn_pipeline_output_into_evidence():
    findings = [{"distribution": "pyyaml", "version": "5.3", "cve": "CVE-2020-14343", "risk": 100, "reachable": True, "loaded": True}]
    events = [
        {"kind": "privilege_escalation", "subject": "10:nginx", "detail": "euid 1000 -> 0", "host": "n1"},
        {"kind": "module_injected", "subject": "10:nginx", "detail": "/tmp/evil.so (deleted)", "host": "n1"},
    ]
    comps = [{"name": "lodash", "version": "4.17.20", "ecosystem": "npm"}]

    f = {e["kind"]: e for e in ingest.from_findings(findings)}
    assert f["cve"]["key"] == "CVE-2020-14343" and f["package"]["key"] == "pyyaml 5.3"
    ev = ingest.from_events(events)
    assert {e["kind"] for e in ev} == {"process", "library"}
    assert ingest.from_components(comps)[0]["key"] == "lodash 4.17.20"


def test_memory_addresses_are_indexed_from_event_detail():
    events = [{"kind": "module_injected", "subject": "10:nginx",
               "detail": "mapped at 0x7f3c00401000 from /tmp/evil.so", "host": "n1"}]
    ev = ingest.from_events(events)
    addrs = [e for e in ev if e["kind"] == "memory_address"]
    assert len(addrs) == 1 and addrs[0]["key"] == "0x7f3c00401000"
    assert addrs[0]["data"]["subject"] == "10:nginx"


def test_batch_ingest_is_searchable():
    s = Store()
    items = ingest.from_findings([{"distribution": "pyyaml", "version": "5.3", "cve": "CVE-2020-14343"}])
    assert s.add_evidence_batch("inc1", items, "orchestrator") == 2
    assert s.search_evidence("CVE-2020", case="inc1")
    assert s.search_evidence("pyyaml", kind="package")


def test_evidence_search_filters_and_dedups():
    s = Store()
    s.add_evidence("c1", "cve", "CVE-2020-14343", {"pkg": "pyyaml"}, "orchestrator")
    s.add_evidence("c1", "library", "yaml", {}, "agent")
    s.add_evidence("c1", "cve", "CVE-2020-14343", {"pkg": "pyyaml"}, "orchestrator")  # duplicate -> ignored

    assert len(s.search_evidence("CVE-2020")) == 1               # dedup held
    assert len(s.search_evidence("CVE-2020", kind="cve")) == 1
    assert len(s.search_evidence("CVE-2020", kind="library")) == 0
    assert s.search_evidence("pyyaml")                            # matches on data, not just key


def test_notes_and_case_export():
    s = Store()
    s.add_evidence("c1", "process", "1234:nginx", {"host": "n1"}, "timeline")
    s.add_note("c1", "alice", "euid dropped to 0 here")
    exp = s.export_case("c1")
    assert exp["case"] == "c1"
    assert len(exp["evidence"]) == 1 and exp["evidence"][0]["kind"] == "process"
    assert exp["notes"][0]["body"] == "euid dropped to 0 here" and exp["notes"][0]["author"] == "alice"


def test_agent_scan_is_indexed_as_searchable_evidence():
    s = Store()
    aid, _ = s.enroll("web-01", "0.1.0")
    s.add_result(aid, {"loaded": ["yaml", "requests", "urllib3"]})
    assert s.search_evidence("urllib3", kind="library")
    assert all(e["source"] == aid for e in s.search_evidence("requests", case=aid))
