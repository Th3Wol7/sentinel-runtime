"""Run from the checkout. All scenario data stays local."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
BACKEND = sorted(str(p) for p in (ROOT.parent / "backend").iterdir() if p.is_dir())
sys.path[:0] = BACKEND

from sentinel_control import analyze, replay, sbom
from sentinel_orchestrator.investigate import investigate
from sentinel_runtimes import java


def evaluate():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, help="new directory for replay artifacts")
    args = parser.parse_args()
    apps = ROOT / "vulnerable-applications"
    with tempfile.TemporaryDirectory() as folder:
        info = Path(folder) / "pyyaml-5.3.dist-info"
        info.mkdir()
        (info / "METADATA").write_text("Name: pyyaml\nVersion: 5.3\n")
        (info / "RECORD").write_text("yaml.py,,\n")
        shutil.copyfile(apps / "python/orders.py", Path(folder) / "orders.py")
        shutil.copyfile(apps / "python/yaml.py", Path(folder) / "yaml.py")
        (info / "top_level.txt").write_text("yaml\n")
        for component, package in [("agent", "sentinel_agent"), ("reachability", "sentinel_reach")]:
            shutil.copytree(ROOT.parent / "backend" / component / package, Path(folder) / package)
        env = dict(os.environ, PYTHONPATH=folder)
        raw = subprocess.check_output([sys.executable, "-S", str(Path(folder) / "orders.py")], env=env)
    assert json.loads(raw)["distributions"] == ["pyyaml"]
    feed = analyze.default_feed()
    result = analyze.analyze_bytes(raw, feed)
    replay.verify(result, raw)
    assert result == analyze.analyze_bytes(raw, feed)
    finding = result["findings"][0]
    components = {c["ref"]: c for c in result["inventory"]}
    assert components[finding["component_ref"]]["name"] == "pyyaml"
    bom = sbom.export(result)
    assert bom == sbom.export(analyze.analyze_bytes(raw, feed))
    assert {c["bom-ref"] for c in json.loads(bom)["components"]} == components.keys()
    if args.output:
        args.output.mkdir(parents=True, exist_ok=False)
        (args.output / "workload.json").write_bytes(raw)
        (args.output / "runtime.cdx.json").write_text(bom, encoding="utf-8")
        (args.output / "investigation.json").write_text(json.dumps(result, indent=2, sort_keys=True))
    assert finding["loaded"] and finding["executed"] and finding["reachable"]
    assert finding["risk"] == finding["risk_breakdown"]["score"]
    nodes = {n["id"]: n for n in result["graph"]["nodes"]}
    call, = [e for e in result["graph"]["edges"] if e["type"] == "CALLED"]
    assert call["observed"] and nodes[call["target"]]["name"] == "yaml.load"
    assert nodes[call["source"]]["pid"] == result["metadata"]["target"]["pid"]
    assert call["finding_id"] == finding["finding_id"]
    assert call["evidence_source"] == "/findings/0/observed_calls"
    assert call["artifact"] == result["metadata"]["evidence_hash"]
    assert result["metadata"]["target"]["pid"] != os.getpid()
    container = json.loads((apps / "container/inventory.json").read_bytes())
    cases = {"python": result["findings"]}
    for name, version in [("container", "2.25.0"), ("patched", "2.31.0")]:
        container["versions"]["requests"] = version
        report = analyze.analyze_bytes(json.dumps(container).encode(), feed)
        cases[name] = report["findings"]
        component, = report["inventory"]
        assert component["version"] == version and component["installed"] and not component["loaded"]
        assert component["correlation"] == ("matched" if name == "container" else "no_match")
        exported, = json.loads(sbom.export(report))["components"]
        assert exported["bom-ref"] == component["ref"] and exported["purl"] == "pkg:pypi/requests@" + version
    assert not cases["container"][0]["loaded"]
    jars = java.recover(json.loads((apps / "java/classpath.json").read_bytes()))
    rules = {"Java": {"log4j-core": [{"id": "CVE-2021-44228", "fixed": "2.15.0", "kev": True}]}}
    cases["java"] = investigate({}, [], {}, components=jars, comp_feed=rules)
    cases["kev"] = [r for r in cases["java"] if r["kev"]]
    assert all(not r["loaded"] and r["states"]["exploitable"] is None for r in cases["java"])
    expected = json.loads((ROOT / "expected-findings/expected.json").read_bytes())
    scenarios = json.loads((ROOT / "attack-scenarios/scenarios.json").read_bytes())
    results = {}
    for name, wanted in expected.items():
        rows = cases[name]
        actual = sorted(r["cve"] for r in rows)
        results[name] = dict(scenario=scenarios[name], expected=wanted, actual=actual,
                             false_positives=sorted(set(actual) - set(wanted)),
                             false_negatives=sorted(set(wanted) - set(actual)),
                             confidence=[r["confidence"] for r in rows])
    print(json.dumps(results, indent=2))
    if any(r["expected"] != r["actual"] for r in results.values()):
        raise SystemExit(1)


if __name__ == "__main__":
    evaluate()
