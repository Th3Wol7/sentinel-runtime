from types import SimpleNamespace
import subprocess

from flask import Flask
import pytest

from sentinel_control import local, local_products as products, local_review as review, local_update


@pytest.mark.parametrize("exe,name,version,cve", [
    ("postgres.exe", "PostgreSQL", "18.1", "CVE-2026-2006"),
    ("postgres.exe", "PostgreSQL", "18.2", None),
    ("mongod.exe", "MongoDB Server", "8.0.1", "CVE-2025-14847"),
    ("mongod.exe", "MongoDB Server", "8.0.17", None),
    ("com.docker.backend.exe", "Docker Desktop Backend", "4.26.1.131620", "CVE-2025-9074"),
    ("windscribeservice.exe", "WindscribeService", "2.9.9", "CVE-2024-6141"),
    ("windscribeservice.exe", "Windscribe", "2.26.9", None),
    ("Docker Desktop.exe", "Docker Desktop Launcher", "4.103.0.249122", None),
    ("mysqld.exe", "MySQL Server", "8.2.0", "CVE-2024-20963"),
    ("python.exe", "Python", "3.12.0", "CVE-2024-7592"),
    ("vmware-authd.exe", "VMware Workstation", "25.0.0 build-24995812", "CVE-2026-22722"),
])
def test_product_ranges(exe, name, version, cve):
    info = products.windows(exe, dict(name=name, version=version))
    assert info["advisory"] == cve
    assert bool(info["condition"]) == bool(cve)
    assert not products.windows(exe, dict(name="different", version=version))
    assert not products.windows(exe, dict(name="Windscribe" if exe != "windscribeservice.exe"
                                        else "Docker Desktop Launcher", version=version))
    if exe in ("mysqld.exe", "mongod.exe"):
        assert "show" in products.update_args(info)


def test_partial_evidence(monkeypatch):
    def row(start, peers):
        return dict(name="postgres.exe", pid=10, started=start, peers=peers, listeners=[5432, 5432])
    peer = dict(ip="203.0.113.1", public=True, port=80, listed="fixture")
    samples = iter([dict(at="1", rows=[row("a", [peer])], skipped=0, network=True, sources=[1]),
                    dict(at="2", rows=[row("b", [])], skipped=1, network=False, sources=[])])
    monkeypatch.setattr(local, "processes", lambda _: next(samples))
    monkeypatch.setattr(review, "identity", lambda r: "/private/postgres.exe")
    monkeypatch.setattr(review, "product", lambda _: products.windows("postgres.exe", dict(name="PostgreSQL", version="18.1")))
    rule = dict(app="Any", ports=["5432"], profile="Public", active=["Public"], anyRemote=True)
    monkeypatch.setattr(review, "exposure", lambda: dict(firewall=[rule], warnings=[], containers=[]))
    monkeypatch.setattr(local.local_nvd, "vulnerabilities", lambda _: (_ for _ in ()).throw(OSError()))
    scan = review.Review(SimpleNamespace(apply=lambda x: None))
    scan.sample(count=2, interval=0)
    result = scan.request("status")
    assert result["state"] == "Finished" and result["samples"] == 2
    assert result["network"] == result["checked"] == result["skipped"] == result["matches"] == 1
    first, second = result["rows"]
    assert first["started"] == "a" and second["started"] == "b"
    assert first["peers"][0]["last"] == "1" and second["peers"] == []
    assert "DROP match" in first["reasons"] and first["priority"] == "Urgent"
    assert first["listeners"] == [5432] and len(first["rules"]) == 1
    assert first["info"]["status"] == "Unchecked" and first["info"]["advisory"]
    assert "/private" not in str(result)


def test_review_session(monkeypatch):
    app = Flask(__name__)
    app.register_blueprint(local.inspector("token", 4444))
    client = app.test_client()
    base = "http://127.0.0.1:4444"
    calls = []
    monkeypatch.setattr(review.Thread, "start", lambda self: calls.append(1))

    def post(action, token="token"):
        return client.post("/v1/local/review", base_url=base, environ_base={"REMOTE_ADDR": "127.0.0.1"},
                           headers={"Origin": base, "Authorization": "Bearer " + token}, json={"action": action})

    assert post("start", "wrong").status_code == 403
    assert post("install").status_code == 400
    assert post("status").json == {"state": "Ready"}
    assert post("start").json == post("start").json == {"samples": 0, "state": "Scanning"}
    assert post("stop").headers["Cache-Control"] == "no-store"
    assert calls == [1]


@pytest.mark.parametrize("same", [True, False])
def test_merged_usr_requires_same_file(monkeypatch, same):
    def query(args):
        if args[-1] == "/usr/bin/sleep":
            raise subprocess.CalledProcessError(1, args)
        if args[-1] == "/bin/sleep":
            return "coreutils: /bin/sleep"
        return "coreutils 1 coreutils 1"

    monkeypatch.setattr(products.Path, "is_file", lambda self: True)
    monkeypatch.setattr(products.platform, "freedesktop_os_release",
                        lambda: dict(ID="ubuntu", VERSION="22.04 LTS", VERSION_ID="22.04"), raising=False)
    monkeypatch.setattr(products.os.path, "samefile", lambda *_: same)
    monkeypatch.setattr(products, "run", query)
    info = products.linux("/usr/bin/sleep")
    if same:
        assert info["ecosystem"] == "Ubuntu:22.04:LTS" and info["package"] == "coreutils"
    else:
        assert info == {}


def test_package_boundary(monkeypatch):
    monkeypatch.setattr(products.Path, "is_file", lambda self: True)
    monkeypatch.setattr(products.platform, "freedesktop_os_release", lambda: {"ID": "debian", "VERSION_ID": "12"}, raising=False)
    answers = iter(["tool: /usr/bin/tool", "tool 2-1 source 2-1"])
    monkeypatch.setattr(products, "run", lambda _: next(answers))
    info = products.linux("/usr/bin/tool")
    assert info["ecosystem"] == "Debian:12" and info["origin"] == "source"
    assert products.update_args(info)[-2:] == ["--", "tool"]
    assert not products.update_args(dict(info, package="-oMalicious"))
    monkeypatch.setattr(review.local_disk, "check_packages", lambda q: {q[0]["id"]: ["DSA-1"]})
    review.enrich({"file": info}, review.Event())
    assert info["ids"] == ["DSA-1"]


def test_terminal_rechecks_before_install(monkeypatch):
    monkeypatch.setattr(local_update.sys, "argv", ["update", "9", "start"])
    monkeypatch.setattr(local_update.sys, "stdin", SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr("builtins.input", lambda _: "tool")
    info = dict(package="tool", product="test", version="1")
    answers = iter([("first", info, ["sudo", "apt-get"]), ("changed", info, ["sudo", "apt-get"])])
    monkeypatch.setattr(local_update, "resolve", lambda *_: next(answers))
    monkeypatch.setattr(local_update.subprocess, "call", lambda _: pytest.fail("stale identity"))
    assert local_update.main() == 1
