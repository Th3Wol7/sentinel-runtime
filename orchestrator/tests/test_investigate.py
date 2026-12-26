"""End-to-end: reachability must re-rank an otherwise identical vulnerability."""
from sentinel_orchestrator import investigate

FEED = {
    "PyPI": {
        "pyyaml": [
            {
                "id": "CVE-2020-14343",
                "fixed": "5.4",
                "severity": "CRITICAL",
                "epss": 0.72,
                "kev": True,
                "functions": ["yaml.load"],
            }
        ]
    }
}
INSTALLED = {"pyyaml": "5.3"}  # < 5.4 -> vulnerable
LOADED = ["yaml"]  # pyyaml is loaded
PKG_TO_DIST = {"yaml": ["pyyaml"]}

REACHES_YAML_LOAD = '''\
import yaml
def run():
    return yaml.load(open("c").read())
run()
'''
NEVER_CALLS_YAML_LOAD = '''\
import yaml
def dump(x):
    return yaml.safe_dump(x)   # loads yaml, but never the vulnerable yaml.load
dump({})
'''


def _one_row(tmp_path, source):
    (tmp_path / "app.py").write_text(source)
    rows = investigate.investigate(INSTALLED, LOADED, FEED, str(tmp_path), PKG_TO_DIST)
    assert len(rows) == 1
    return rows[0]


def test_loaded_vulnerable_and_reachable_scores_high(tmp_path):
    row = _one_row(tmp_path, REACHES_YAML_LOAD)
    assert row["loaded"] and row["reachable"] is True
    assert row["evidence"][-1] == "yaml.load"
    assert row["risk"] >= 90


def test_loaded_vulnerable_but_unreachable_is_deprioritized(tmp_path):
    row = _one_row(tmp_path, NEVER_CALLS_YAML_LOAD)
    assert row["loaded"] and row["reachable"] is False
    # Same CVE, same package, loaded — but the vulnerable function isn't reached.
    reachable_risk = investigate.vulns.risk_score("CRITICAL", True, 0.72, True, True)
    assert row["risk"] < reachable_risk


def test_merge_modules_unions_dedups_and_tolerates_none():
    assert investigate.merge_modules(["a", "b"], ["b", "c"], None) == ["a", "b", "c"]
    assert investigate.merge_modules(None, None) == []


def test_without_source_reachability_is_unknown(tmp_path):
    rows = investigate.investigate(INSTALLED, LOADED, FEED, None, PKG_TO_DIST)
    assert rows[0]["reachable"] is None  # not analyzed


def test_business_criticality_changes_risk():
    base = investigate.vulns.risk_score("MEDIUM", True, 0.1, False)
    crit = investigate.vulns.risk_score("MEDIUM", True, 0.1, False, None, {"criticality": "critical"})
    low = investigate.vulns.risk_score("MEDIUM", True, 0.1, False, None, {"criticality": "low"})
    assert crit > base > low


def test_multi_ecosystem_components_merge_into_the_view(tmp_path):
    (tmp_path / "app.py").write_text(REACHES_YAML_LOAD)
    comp_feed = {"npm": {"lodash": [{"id": "CVE-2021-23337", "fixed": "4.17.21", "severity": "HIGH"}]}}
    rows = investigate.investigate(
        INSTALLED, LOADED, FEED, str(tmp_path), PKG_TO_DIST,
        components=[{"name": "lodash", "version": "4.17.20", "ecosystem": "npm"}],
        comp_feed=comp_feed,
    )
    npm = [r for r in rows if r.get("ecosystem") == "npm"]
    assert npm and npm[0]["cve"] == "CVE-2021-23337"  # Node dependency now in the ranked view


def test_host_context_raises_risk(tmp_path):
    (tmp_path / "app.py").write_text(NEVER_CALLS_YAML_LOAD)  # reachable=False -> deprioritized
    base = investigate.investigate(INSTALLED, LOADED, FEED, str(tmp_path), PKG_TO_DIST)[0]
    exposed = investigate.investigate(
        INSTALLED, LOADED, FEED, str(tmp_path), PKG_TO_DIST,
        context={"internet_exposed": True, "root": True},
    )[0]
    assert exposed["risk"] > base["risk"]
    assert exposed["context"]["root"] is True


def test_runtime_observation_overrides_static_miss(tmp_path):
    # Statically, yaml.load is never called here — static would say unreachable.
    (tmp_path / "app.py").write_text("import yaml\ndef d():return yaml.safe_dump({})\nd()\n")
    rows = investigate.investigate(
        INSTALLED, LOADED, FEED, str(tmp_path), PKG_TO_DIST, executed={"yaml.load"}
    )
    r = rows[0]
    assert r["reachable"] is True
    assert "observed" in r["evidence"][0]
    assert r["risk"] >= 90  # runtime-confirmed vuln ranks top
