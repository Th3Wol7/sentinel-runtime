import io
import json
import os
import subprocess
import sys
from types import SimpleNamespace

import psutil
import pytest
from flask import Flask

from sentinel_control import local, local_disk
from sentinel_control.server import create_app
from sentinel_control.store import Store


def test_local_boundary():
    assert not any("/local/" in rule.rule for rule in create_app(Store(), "a", "b").url_map.iter_rules())
    app = Flask(__name__)
    app.register_blueprint(local.inspector("test", 1234))
    client = app.test_client()
    origin = "http://127.0.0.1:1234"
    headers = {"Origin": origin, "Authorization": "Bearer test"}

    def post(base=origin, address="127.0.0.1", **values):
        return client.post("/v1/local/scan", base_url=base, headers={**headers, **values},
                           environ_base={"REMOTE_ADDR": address}, json={"action": "status"})

    assert post().headers["Cache-Control"] == "no-store"
    assert post().json["state"] == "Ready"
    assert post(Authorization="Bearer invalid").status_code == 403
    assert post(Origin="https://example.org").status_code == 403
    assert post(base="http://localhost:1234").status_code == 403
    assert post(address="192.0.2.4").status_code == 403
    assert client.post("/v1/local/scan", base_url=origin, headers=headers, json={"path": "/"}).status_code == 400


@pytest.mark.skipif(sys.platform == "darwin", reason="psutil does not support macOS memory maps")
def test_capture_live_child():
    child = subprocess.Popen([sys.executable, "-c", "import time;print('ok',flush=True);time.sleep(60)"],
                             stdout=subprocess.PIPE)
    try:
        assert child.stdout.readline().strip() == b"ok"
        started = local.timestamp(psutil.Process(child.pid).create_time())
        with pytest.raises(ValueError):
            local.capture(os.getpid(), started)
        with pytest.raises(ValueError):
            local.capture(child.pid, "stale")
        result = local.capture(child.pid, started)
        report = result["report"]
        assert report["metadata"]["target"]["pid"] == child.pid
        assert json.loads(result["raw"]) == report["recovered"]
        assert report["inventory"] and not report["findings"]
        assert all(row["loaded"] and not row["executed"] and row["correlation"] == "unchecked"
                   for row in report["inventory"])
    finally:
        child.terminate()
        child.wait(timeout=10)


def test_peer_and_unavailable(monkeypatch):
    process = SimpleNamespace(pid=99999, name=lambda: "app", create_time=lambda: 10)
    peer = SimpleNamespace(pid=process.pid, status=psutil.CONN_ESTABLISHED,
                           raddr=SimpleNamespace(ip="::ffff:192.0.2.1", port=443))
    listener = SimpleNamespace(pid=process.pid, status=psutil.CONN_LISTEN,
                               laddr=SimpleNamespace(ip="::", port=8000))
    def iterator():
        return [process]

    iterator.cache_clear = lambda: None
    monkeypatch.setattr(psutil, "process_iter", iterator)
    monkeypatch.setattr(psutil, "net_connections", lambda kind: [peer, listener])
    row = local.processes({local.ipaddress.ip_address("192.0.2.1")})["rows"][0]
    assert row["listeners"] == [8000]
    assert row["peers"] == [dict(ip="192.0.2.1", port=443, public=False, match=True)]

    def denied(kind):
        raise psutil.AccessDenied()

    monkeypatch.setattr(psutil, "net_connections", denied)
    assert local.processes(set())["network"] is False


def test_selected_folder(tmp_path, monkeypatch):
    metadata = tmp_path / "lib" / "pkg.dist-info"
    metadata.mkdir(parents=True)
    (metadata / "METADATA").write_text("Name: pkg\nVersion: 1.2.3\n")
    npm = tmp_path / "node_modules" / "@example" / "lib"
    npm.mkdir(parents=True)
    (npm / "package.json").write_text('{"name":"@example/lib","version":"2.0.1"}')
    (tmp_path / "package.json").write_text('{"name":"ignore","version":"1"}')
    broken = tmp_path / "node_modules" / "broken"
    broken.mkdir()
    (broken / "package.json").write_text("[]")
    if os.name != "nt":
        (tmp_path / "loop").symlink_to(tmp_path)
    monkeypatch.setattr(local_disk, "choose_folder", lambda: str(tmp_path))
    disk = local_disk.DiskScan()
    disk.run()
    status = disk.status()
    assert status["state"] == "Finished" and status["skipped"] >= 1
    assert {(p["ecosystem"], p["name"]) for p in status["packages"]} == {("PyPI", "pkg"), ("npm", "@example/lib")}
    with pytest.raises(ValueError):
        disk.select(["unknown"])
    disk.cancel.set()
    assert disk.walk(tmp_path) == "Stopped early"


def test_advisory_boundary(monkeypatch):
    p = dict(name="pkg", version="1", ecosystem="PyPI", id="key", path="private")
    response = {"results": [{"vulns": [{"id": "CVE-2020-1234"}]}]}

    def reply(req, timeout):
        assert req.full_url == "https://api.osv.dev/v1/querybatch"
        assert json.loads(req.data) == {"queries": [{"package": {"name": "pkg", "ecosystem": "PyPI"}, "version": "1"}]}
        return io.BytesIO(json.dumps(response).encode())

    monkeypatch.setattr(local_disk.urllib.request, "urlopen", reply)
    assert local_disk.check_packages([p]) == {"key": ["CVE-2020-1234"]}
    for results in ([], [{"next_page_token": "more"}], [{"vulns": None}]):
        response["results"] = results
        with pytest.raises(ValueError):
            local_disk.check_packages([p])

def test_catalog_matches_version_product_and_release(monkeypatch):
    from sentinel_control import local_nvd

    cpe = "cpe:2.3:a:example:app:1.2.3:-:*:*:*:*:*:*"
    entries = [cpe, cpe.replace("app:", "app_driver:"), cpe.replace("1.2.3", "1.2.4"),
               cpe.replace(":-:", ":beta1:"), cpe.replace(":a:", ":o:")]
    products = [{"cpe": {"cpeName": i, "deprecated": False}} for i in entries]

    def page(endpoint, params, field):
        if endpoint == "cpes":
            assert params == {"keywordSearch": "Example App 1.2.3"}
            return products, True
        assert params == {"cpeName": cpe, "isVulnerable": "", "noRejected": ""}
        return [{"cve": {"id": "CVE-2020-1234"}}], False

    monkeypatch.setattr(local_nvd, "page", page)
    assert local_nvd.catalog("Example App", "1.2.3") == dict(items=[cpe], partial=True)
    assert local_nvd.vulnerabilities(cpe) == dict(items=["CVE-2020-1234"], partial=False)
    with pytest.raises(ValueError):
        local_nvd.vulnerabilities("https://example.com/")

def test_multiecosystem_inventory(tmp_path):
    import zipfile

    (tmp_path / "service.deps.json").write_text(json.dumps({"libraries": {
        "Demo/1.2": {"type": "package"}, "App/2": {"type": "project"}}}))
    composer = tmp_path / "vendor" / "composer"
    composer.mkdir(parents=True)
    (composer / "installed.json").write_text('{"packages":[{"name":"org/demo","version":"1.2"}]}')
    with zipfile.ZipFile(tmp_path / "component.jar", "w") as jar:
        jar.writestr("META-INF/maven/org/demo/pom.properties", "groupId=org\nartifactId=demo\nversion=1.2\n")
    (tmp_path / "invalid.jar").write_bytes(b"invalid")
    disk = local_disk.DiskScan()
    assert disk.walk(tmp_path) == "Finished"
    assert disk.skipped == 1
    assert {(item["ecosystem"], item["name"]) for item in disk.items.values()} == {
        ("NuGet", "Demo"), ("Maven", "org:demo"), ("Packagist", "org/demo")}
    disk.items["win"] = {"ecosystem": "Windows"}
    with pytest.raises(ValueError):
        disk.select(["win"])


def test_reputation_is_local_cached_and_fails_closed(monkeypatch):
    from sentinel_control import local_reputation as rep

    clock = [1000000]
    monkeypatch.setattr(rep.time, "time", lambda: clock[0])
    calls = []

    def feed(url, timeout):
        calls.append(url)
        cidr = "192.0.2.0/24" if "v4" in url else "2001:db8::/32"
        meta = dict(timestamp=1000000, type="metadata", records=1, copyright="test")
        return io.BytesIO((json.dumps(dict(cidr=cidr, sblid="test")) + "\n" + json.dumps(meta)).encode())

    monkeypatch.setattr(rep, "urlopen", feed)
    reputation = rep.Reputation()

    def sample():
        peers = [dict(ip=ip, public=True) for ip in ("192.0.2.4", "192.0.3.1", "2001:db8::1")]
        reputation.apply({"rows": [{"peers": peers}]})
        return ["listed" in p for p in peers]

    assert sample() == sample() == [True, False, True]
    assert calls == [f"https://www.spamhaus.org/drop/drop_v{v}.json" for v in (4, 6)]
    clock[0] += 8 * 86400
    assert not any(sample()) and not reputation.sources


def test_partial_windows_inventory(monkeypatch):
    from sentinel_control import local_windows
    reg = SimpleNamespace(HKEY_LOCAL_MACHINE=1, HKEY_CURRENT_USER=2, KEY_WOW64_64KEY=64, KEY_WOW64_32KEY=32)
    monkeypatch.setitem(sys.modules, "winreg", reg)

    def entries(reg, hive, flag, source, warnings):
        if flag == 32:
            raise PermissionError
        yield dict(name="App", version="1", publisher="", source=source, key="app")

    def denied():
        raise OSError

    monkeypatch.setattr(local_windows, "registry_entries", entries)
    monkeypatch.setattr(local_windows, "store_packages", denied)
    result = local_windows.inventory()
    assert len(result["apps"]) == 2 and len(result["warnings"]) == 2
