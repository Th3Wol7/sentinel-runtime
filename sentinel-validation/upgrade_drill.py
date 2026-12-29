"""Build two local test releases and verify slot selection and recovery."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from sentinel_agent import releases


def drill(root):
    source = Path(__file__).resolve().parents[1] / "backend/agent"
    ready = root / "ready"
    ready.mkdir()
    approvals = {}
    for version in ("0.1.1", "0.1.2"):
        fixture = root / version
        shutil.copytree(source, fixture, ignore=shutil.ignore_patterns("build", "*.egg-info", "__pycache__"))
        for name in ("pyproject.toml", "sentinel_agent/__init__.py"):
            path = fixture / name
            text = path.read_text(encoding="utf-8")
            path.write_text(text.replace('"0.1.0"', f'"{version}"'), encoding="utf-8")
        subprocess.run(["uv", "build", "--wheel", "--out-dir", str(root), str(fixture)], check=True)
        wheel = root / f"sentinel_agent-{version}-py3-none-any.whl"
        approvals[version] = hashlib.sha256(wheel.read_bytes()).hexdigest()
        (root / "approved.json").write_text(json.dumps(approvals))
        from sentinel_agent.fleet import stage_upgrade
        stage_upgrade(root, version)
        assert releases.activate(root, version) == version
        state = json.loads((root / "active.json").read_bytes())
        interpreter = releases.verify(root, state["current"])
        subprocess.run([interpreter, "-I", "-m", "sentinel_agent.fleet", "--help"],
                       check=True, stdout=subprocess.DEVNULL)
    assert releases.activate(root) == "0.1.1"
    before = (root / "active.json").read_bytes()
    (ready / wheel.name).write_bytes(b"corrupt")
    try:
        releases.activate(root, "0.1.2")
    except ValueError:
        assert before == (root / "active.json").read_bytes()
    else:
        raise AssertionError("Corrupt wheel accepted")
    print("Upgrade, rollback and rejected replacement verified", sys.version.split()[0])


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        drill(Path(tmp))
