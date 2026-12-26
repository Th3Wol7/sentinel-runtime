"""Reachability tests over a fixture project written to a tmp dir."""
from sentinel_reach import callgraph, reach

APP_MAIN = '''\
import yaml
from app.util import parse_config

def run():
    data = parse_config()
    return yaml.load(data)        # vulnerable AND reachable (run called below)

def unused():
    import os
    os.system("danger")           # reachable only if unused() is -- it is not

run()
'''

APP_UTIL = '''\
def parse_config():
    return open("c.yaml").read()
'''


def build_project(tmp_path):
    app = tmp_path / "app"
    app.mkdir()
    (app / "__init__.py").write_text("")
    (app / "main.py").write_text(APP_MAIN)
    (app / "util.py").write_text(APP_UTIL)
    return callgraph.build(tmp_path)


def test_vulnerable_function_called_is_reachable(tmp_path):
    cg = build_project(tmp_path)
    seen, parent = reach.reachable(cg)
    assert reach.find_match("yaml.load", seen)
    path = reach.path_to("yaml.load", seen, parent)
    assert path[0] == "app.main:<module>"
    assert "app.main.run" in path and path[-1] == "yaml.load"


def test_dead_code_vulnerability_is_not_reachable(tmp_path):
    cg = build_project(tmp_path)
    seen, _ = reach.reachable(cg)
    # os.system sits in unused(), which nothing calls -> dead, not reachable.
    assert reach.find_match("os.system", seen) is None


def test_local_function_chain_is_followed(tmp_path):
    cg = build_project(tmp_path)
    seen, _ = reach.reachable(cg)
    assert "app.util.parse_config" in seen  # reached via run() -> parse_config()


def test_entry_restriction_prunes_unrelated_roots(tmp_path):
    cg = build_project(tmp_path)
    # Rooting only at parse_config must NOT reach yaml.load.
    seen, _ = reach.reachable(cg, roots={"app.util.parse_config"})
    assert reach.find_match("yaml.load", seen) is None


def test_match_prefix_semantics():
    names = {"yaml.load", "app.main.run"}
    assert reach.find_match("yaml", names) == "yaml.load"  # module matches symbol
    assert reach.find_match("yaml.safe_load", names) is None
