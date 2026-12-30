import asyncio
import json
from pathlib import Path
import secrets
import shutil
import threading

import pytest

from sentinel_mcp import dashboard as ui, server


def test_tool_discovery_and_permissions(monkeypatch):
    tools = asyncio.run(server.mcp.list_tools())
    assert {t.name for t in tools} >= {"workstation", "dashboard_read", "dashboard_write", "investigate",
                                     "capabilities", "analyze_capture", "inspect_artifact",
                                     "analyze_runtime_risk", "generate_report"}
    for key in ("WRITE", "LOCAL", "ONLINE", "SECRETS"):
        monkeypatch.delenv("SENTINEL_MCP_" + key, raising=False)
    with pytest.raises(PermissionError):
        server.workstation("processes")
    with pytest.raises(PermissionError):
        server.dashboard_write("delete_report", True, "1")
    monkeypatch.setenv("SENTINEL_MCP_WRITE", "1")
    with pytest.raises(PermissionError):
        server.dashboard_write("delete_report", False, "1")
    with pytest.raises(PermissionError):
        server.dashboard_write("create_key", True)
    monkeypatch.setenv("SENTINEL_MCP_LOCAL", "1")
    with pytest.raises(PermissionError):
        server.workstation("installed-scan", {"action": "start", "online": True})
    for id in ("..", "../users", "%2f", "a?b", "a#b", ""):
        with pytest.raises(ValueError):
            server.dashboard_read("agent", id)
    monkeypatch.setenv("SENTINEL_MCP_URL", "http://example.org")
    with pytest.raises(ValueError):
        server.dashboard_read("reports")


def test_local_dispatch(monkeypatch):
    local = pytest.importorskip("sentinel_control.local")
    monkeypatch.setenv("SENTINEL_MCP_LOCAL", "1")
    monkeypatch.setattr(local, "processes", lambda _: {"rows": [{"pid": 4}, {"pid": 8}]})
    result = asyncio.run(server.mcp.call_tool("workstation", {"operation": "processes", "offset": 1}))
    assert json.loads(result.content[0].text)["rows"] == [{"pid": 8}]


def test_round_trip(monkeypatch, tmp_path):
    control = pytest.importorskip("sentinel_control.server")
    from sentinel_control.store import Store
    token = secrets.token_hex()
    httpd = control.make_server(Store(), token, secrets.token_hex(), host="127.0.0.1", port=0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    monkeypatch.setenv("SENTINEL_MCP_URL", "http://127.0.0.1:" + str(httpd.server_address[1]))
    monkeypatch.setenv("SENTINEL_MCP_TOKEN", token)
    monkeypatch.setenv("SENTINEL_MCP_WRITE", "1")
    monkeypatch.setenv("SENTINEL_MCP_INPUT", str(tmp_path))
    (tmp_path / "target.json").write_text('{"shared_objects":["/lib/libdemo.so"]}')
    try:
        assert server.dashboard_read("reports")["reports"] == []
        report = server.analyze_capture("target.json")
        id = report["id"]
        assert server.dashboard_read("report", id)["id"] == id
        assert server.dashboard_read("cyclonedx", id)["bomFormat"] == "CycloneDX"
        server.dashboard_write("delete_report", True, id)
        assert server.dashboard_read("reports")["reports"] == []
    finally:
        httpd.shutdown()
        httpd.server_close()


@pytest.mark.skipif(not shutil.which("node"), reason="Requires Node")
def test_redaction_and_exports(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINEL_MCP_FRONTEND", str(Path(__file__).resolve().parents[3] / "frontend"))
    monkeypatch.setenv("SENTINEL_MCP_INPUT", str(tmp_path))
    with pytest.raises(ValueError):
        ui.input_file("../target.json")
    request = {"method": "GET", "url": "https://example.org/private?token=hidden"}
    (tmp_path / "x.har").write_text(json.dumps({"log": {"entries": [{"request": request}]}}))
    result = server.inspect_artifact("x.har", "har")
    assert "credential" in str(result) and "hidden" not in str(result)
    (tmp_path / "report.json").write_text("[]")
    assert server.inspect_artifact("report.json", "technical").startswith("component,version")
    assert "Executive Summary" in server.inspect_artifact("report.json", "executive")
