"""Offline tests: no live interpreter, no network. These guard the core claims."""
from sentinel_agent import recover, vulns

PKG_TO_DIST = {"requests": ["requests"], "yaml": ["pyyaml"], "jinja2": ["jinja2"]}
FEED = {
    "PyPI": {
        "requests": [{"id": "CVE-A", "fixed": "2.31.0", "severity": "MEDIUM", "epss": 0.2, "kev": False}],
        "pyyaml": [{"id": "CVE-B", "fixed": "5.4", "severity": "CRITICAL", "epss": 0.7, "kev": True}],
    }
}


def test_classify_separates_loaded_from_installed():
    installed = {"requests": "2.25.0", "pyyaml": "5.3", "jinja2": "3.0.0"}
    loaded = ["requests", "requests.sessions", "os"]  # jinja2 and pyyaml never imported
    by_name = {r["distribution"]: r for r in recover.classify(installed, loaded, PKG_TO_DIST)}
    assert by_name["requests"]["status"] == "LOADED"
    assert by_name["pyyaml"]["status"] == "NOT_LOADED"
    assert by_name["jinja2"]["status"] == "NOT_LOADED"


def test_offline_match_respects_fixed_version():
    assert vulns.match_offline("requests", "2.25.0", FEED)  # below fixed -> vulnerable
    assert not vulns.match_offline("requests", "2.31.0", FEED)  # at fixed -> safe
    assert not vulns.match_offline("requests", "2.32.0", FEED)


def test_loaded_vuln_outranks_dormant_one():
    loaded_critical_kev = vulns.risk_score("CRITICAL", loaded=True, epss=0.7, kev=True)
    dormant_same_cve = vulns.risk_score("CRITICAL", loaded=False, epss=0.7, kev=True)
    assert loaded_critical_kev > dormant_same_cve
    assert loaded_critical_kev <= 100.0


def test_correlate_sorts_by_runtime_risk():
    installed = {"requests": "2.25.0", "pyyaml": "5.3"}
    loaded = ["requests"]  # only requests is in the runtime surface
    classified = recover.classify(installed, loaded, PKG_TO_DIST)
    report = vulns.correlate(classified, FEED)
    assert report[0]["max_risk"] >= report[-1]["max_risk"]
    # pyyaml CVE is critical+kev but DORMANT; requests is loaded. Loaded wins the surface
    # even though both carry risk — assert loaded requests is flagged vulnerable.
    req = next(r for r in report if r["distribution"] == "requests")
    assert req["status"] == "LOADED" and req["vulnerabilities"]


def test_target_cli_uses_trace_and_target_inventory(tmp_path, capsys):
    import json
    from sentinel_agent.cli import main

    artifact = tmp_path / "target.json"
    artifact.write_text(json.dumps({
        "target": {"system": "test", "pid": 10, "process": "orders"}, "inventory": True,
        "versions": {"pyyaml": "5.3"}, "imports_by_distribution": {"pyyaml": ["yaml"]},
        "python_top_level": ["yaml"], "executed": ["yaml.load"], "acquired_at": "2026-01-01T00:00:00Z",
    }))
    assert main(["scan", "--snapshot", str(artifact), "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert len(rows) == 1
    finding = rows[0]["vulnerabilities"][0]
    assert finding["states"]["executed"] and finding["risk"] == rows[0]["max_risk"] == 100
