"""Run inside the built control image without network or checkout imports."""
import io
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from sentinel_control.analyze import analyze_bytes, default_feed
from sentinel_control.replay import verify
from sentinel_control.server import create_app
from sentinel_control.store import Store


with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    info = root / "pyyaml-5.3.dist-info"
    info.mkdir()
    (info / "METADATA").write_text("Name: pyyaml\nVersion: 5.3\n")
    (info / "RECORD").write_text("yaml.py,,\n")
    (info / "top_level.txt").write_text("yaml\n")
    (root / "yaml.py").write_text("def load(x): return x")
    (root / "orders.py").write_text(
        "import json, yaml\nfrom sentinel_agent.capture import snapshot\n"
        "print(json.dumps(snapshot(lambda: yaml.load('fixture'))))"
    )
    raw = subprocess.check_output([sys.executable, str(root / "orders.py")])
    client = create_app(Store(), "smoke", "fixture").test_client()
    headers = {"Authorization": "Bearer smoke"}
    report = client.post("/v1/analyze", headers=headers, data={"file": (io.BytesIO(raw), "orders.json")}).get_json()
    saved = client.get("/v1/reports/" + report["id"], headers=headers).get_json()
    assert saved["findings"][0]["executed"]
    assert {n["component_ref"] for n in saved["graph"]["nodes"] if "component_ref" in n} == {
        r["ref"] for r in saved["inventory"]}
    assert any(e["type"] == "CALLED" for e in saved["graph"]["edges"])
    bom = client.get("/v1/reports/" + report["id"] + "/cyclonedx", headers=headers).get_json()
    assert {c["bom-ref"] for c in bom["components"]} == {c["ref"] for c in saved["inventory"]}
    assert len(bom["components"]) > len(saved["findings"])
    print("Saved investigation replay matched", verify(saved, raw))
    maps = b"00400000-00401000 r-xp 00000000 08:01 1 /usr/lib/libdemo.so\n"
    assert "libdemo.so" in analyze_bytes(maps, default_feed())["recovered"]["shared_objects"]
    print("Mapping recovery passed")
