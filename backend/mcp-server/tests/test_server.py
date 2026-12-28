from sentinel_mcp.server import build_orchestrate_cmd


def test_cmd_is_json_only_by_default():
    assert build_orchestrate_cmd() == ["sentinel-orchestrate", "--json"]


def test_cmd_includes_each_source():
    cmd = build_orchestrate_cmd(source="./app", snapshot="s.json", core="core.1", core_python="python3.10-dbg")
    assert cmd == [
        "sentinel-orchestrate", "--json",
        "--source", "./app",
        "--snapshot", "s.json",
        "--core", "core.1",
        "--core-python", "python3.10-dbg",
    ]


def test_falsy_values_are_skipped():
    assert "--source" not in build_orchestrate_cmd(source="")
