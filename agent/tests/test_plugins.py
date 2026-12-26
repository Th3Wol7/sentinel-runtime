from sentinel_agent import plugins


def test_discovers_installed_entry_points():
    all_eps = plugins.discover()
    assert isinstance(all_eps, list) and all(set(e) == {"group", "name", "value"} for e in all_eps)

    # Our own console scripts are entry points installed in the test env.
    scripts = {e["name"] for e in plugins.discover("console_scripts")}
    assert "sentinel-agent" in scripts
