from sentinel_reach import dynamic

SRC = '''
import importlib
from flask import Flask
app = Flask(__name__)

@app.route("/legacy")
def legacy():
    return "ok"

@app.get("/users/<id>")
def get_user(id):
    mod = importlib.import_module("plugins." + id)   # dynamic import
    handler = getattr(mod, "run")                     # reflection
    return handler()

def boot():
    exec(open("cfg.py").read())                       # exec
    __import__("late_module")                         # dynamic import
'''


def test_detects_reflection_and_dynamic_imports():
    kinds = sorted({r["kind"] for r in dynamic.detect_reflection(SRC)})
    assert kinds == ["dynamic_import", "exec", "getattr_dispatch"]
    assert any(r["name"] == "importlib.import_module" for r in dynamic.detect_reflection(SRC))


def test_maps_api_endpoints():
    eps = {(e["method"], e["path"]): e for e in dynamic.detect_endpoints(SRC)}
    assert eps[("ANY", "/legacy")]["function"] == "legacy"
    assert eps[("GET", "/users/<id>")]["function"] == "get_user"
