"""Exercise three real cooperating runtimes in disposable directories."""
import json
from pathlib import Path
import subprocess
import tempfile
import os
import sys

from sentinel_control import analyze, replay, sbom

ROOT = Path(__file__).resolve().parents[1]


def run(*args, **env):
    subprocess.run(args, check=True, env={**os.environ, **env}, cwd=work, timeout=90)


def verify(folder):
    snapshots = []
    for path in folder.glob("*.json"):
        raw = path.read_bytes()
        result = analyze.analyze_bytes(raw, analyze.default_feed())
        replay.verify(result, raw, allow_partial=True)
        if result["inventory"]:
            assert len(json.loads(sbom.export(result))["components"]) == len(result["inventory"])
        else:
            try:
                sbom.export(result)
            except ValueError as error:
                assert "No inventory" in str(error)
            else:
                raise AssertionError("Empty inventory exported")
        snapshots.append((result["metadata"]["timestamp"], {row["name"] for row in result["inventory"] if row["loaded"]}))
    assert snapshots
    return [items for _, items in sorted(snapshots)]


with tempfile.TemporaryDirectory() as tmp:
    work = Path(tmp)
    for name in ("python", "node", "java"):
        (work / name).mkdir()

    (work / "trialplugin.py").write_text("value = 1")
    (work / "sample.py").write_text("""
from sentinel_agent.capture import monitor
import time, sys
with monitor('python', 0.15):
    import trialplugin
    time.sleep(2)
    del sys.modules['trialplugin']
""")
    run(sys.executable, "sample.py")
    py = verify(work / "python")
    assert "trialplugin" not in py[0] and any("trialplugin" in x for x in py) and "trialplugin" not in py[-1]

    module = work / "node_modules" / "test-plugin"
    module.mkdir(parents=True)
    (module / "package.json").write_text('{"name":"test-plugin","version":"1.0.0"}')
    (module / "index.js").write_text("module.exports = 1")
    (work / "sample.cjs").write_text("""
require('test-plugin');
setTimeout(() => { delete require.cache[require.resolve('test-plugin')]; }, 500);
setTimeout(() => {}, 800);
""")
    run("node", "--require", ROOT / "backend/control-plane/sentinel_control/commonjs.cjs", "sample.cjs",
        SENTINEL_SAMPLE_MS="150", SENTINEL_CAPTURE_PATH=str(work / "node/final.json"))
    node = verify(work / "node")
    assert "test-plugin" in node[0] and "test-plugin" not in node[-1]

    (work / "Sample.java").write_text('public class Sample { public static void main(String[] a) {} }')
    (work / "Unused.java").write_text("public class Unused {}")
    (work / "agent.mf").write_text("Premain-Class: InventoryAgent\n")
    (work / "version.mf").write_text("Implementation-Version: 1.2.3\n")
    run("javac", "-d", ".", ROOT / "backend/runtimes/java/InventoryAgent.java", "Sample.java", "Unused.java")
    run("jar", "cfm", "agent.jar", "agent.mf", "InventoryAgent.class")
    run("jar", "cfm", "sample.jar", "version.mf", "Sample.class")
    run("jar", "cf", "unused.jar", "Unused.class")
    run("java", "-javaagent:agent.jar=java", "-cp", "sample.jar" + os.pathsep + "unused.jar", "Sample")
    assert verify(work / "java") == [{"sample.jar"}]
    assert json.loads(next((work / "java").glob("*.json")).read_bytes())["java_packages"][0]["version"] == "1.2.3"
    (work / "esm").mkdir()
    (module / "index.mjs").write_text("export default 1")
    (work / "sample.mjs").write_text("await import('test-plugin/index.mjs')")
    if subprocess.call(["node", "-e", "process.exit(require('node:module').registerHooks ? 0 : 1)"]) == 0:
        run("node", "--require", ROOT / "backend/control-plane/sentinel_control/commonjs.cjs", "sample.mjs",
            SENTINEL_NODE_ESM="1", SENTINEL_CAPTURE_PATH=str(work / "esm/final.json"))
        assert verify(work / "esm") == [{"test-plugin"}]
        print("ES module load passed")
    else:
        print("ES module probe skipped on older Node")
    (work / "maven").mkdir()
    meta = work / "META-INF/maven/org.test/sample"
    meta.mkdir(parents=True)
    (meta / "pom.properties").write_text("groupId=org.test\nartifactId=sample\nversion=1.2.3\n")
    run("jar", "cfm", "identified.jar", "version.mf", "Sample.class", "META-INF/maven")
    run("java", "-javaagent:agent.jar=maven", "-cp", "identified.jar", "Sample")
    assert verify(work / "maven") == [{"org.test:sample"}]
    print("Python, CommonJS, JVM JARs, Maven attribution, replay and CycloneDX passed")
