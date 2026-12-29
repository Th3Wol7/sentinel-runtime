import json

import pytest

from sentinel_control import analyze, sbom


def report(rec):
    return analyze.analyze_bytes(json.dumps(rec).encode(), analyze.default_feed())


def test_inventory_without_advisories():
    doc = report({"inventory": True, "distributions": ["Demo-Pkg", "demo_pkg", "unknown"],
                  "versions": {"demo_pkg": "1.2", "idle": "3.0"}, "imports_by_distribution": {"Demo-Pkg": ["demo"]},
                  "python_top_level": ["demo", "loose", "demo.sub"], "shared_objects": ["libdemo.so"]})
    rows = {r["name"]: r for r in doc["inventory"]}
    assert not doc["findings"] and len(doc["inventory"]) == 5
    assert rows["Demo-Pkg"]["load_evidence"] == ["demo"]
    assert rows["idle"]["installed"] and rows["idle"]["loaded"] is None
    assert rows["idle"]["correlation"] == "unchecked"
    assert rows["idle"]["unchecked_reason"] == "no package rules"
    assert rows["unknown"]["correlation"] == "unchecked" and rows["unknown"]["version"] is None
    assert rows["loose"]["kind"] == "module" and rows["libdemo.so"]["loaded"]
    data = sbom.export(doc)
    assert data == sbom.export(json.loads(json.dumps(doc)))
    bom = json.loads(data)
    assert bom["specVersion"] == "1.6" and "vulnerabilities" not in bom
    items = {c["name"]: c for c in bom["components"]}
    assert items.keys() == rows.keys()
    assert items["Demo-Pkg"]["purl"] == "pkg:pypi/demo-pkg@1.2"
    assert "version" not in items["unknown"] and "purl" not in items["loose"]


def test_ambiguous_import_and_advisory_link():
    doc = report({"versions": {"pyyaml": "5.3", "another": "1"}, "python_top_level": ["yaml"],
                  "imports_by_distribution": {"another": ["yaml"]}})
    assert [r["name"] for r in doc["inventory"] if r["loaded"]] == ["yaml"]
    finding = doc["findings"][0]
    assert not finding["loaded"]
    bom = json.loads(sbom.export(doc))
    assert bom["vulnerabilities"][0]["affects"] == [{"ref": finding["component_ref"]}]
    assert next(c["name"] for c in bom["components"] if c["bom-ref"] == finding["component_ref"]) == "pyyaml"


def test_export_fails_closed():
    with pytest.raises(ValueError, match="No inventory"):
        sbom.export(report([{"cve": "claim"}]))
    doc = report(["example"])
    doc["inventory"][0]["version"] = 123
    with pytest.raises(ValueError, match="schema validation"):
        sbom.export(doc)
    with pytest.raises(ValueError, match="Conflicting"):
        report({"versions": {"Foo": "1", "foo": "2"}})


def test_trace_is_not_snapshot_residency():
    doc = report({"target": {"system": "fixture", "process": "orders", "pid": 1},
                  "versions": {"pyyaml": "5.3"}, "executed": ["yaml.load"]})
    item, = doc["inventory"]
    assert item["executed"] and item["loaded"] is None
    assert item["trace_evidence"] == ["yaml"] and not item["load_evidence"]
    assert doc["findings"][0]["executed"] and not doc["findings"][0]["loaded"]
