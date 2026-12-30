import json
from types import SimpleNamespace

from sentinel_control import local, local_windows as win


def test_store_kinds_and_package_boundary(monkeypatch):
    rows = [dict(Name="Demo", Publisher="Vendor", Version="1", PackageFullName=kind,
                 IsFramework=kind == "Framework", IsResourcePackage=kind == "Resource",
                 IsBundle=kind == "Bundle", InstallLocation=r"C:\Packages\Demo")
            for kind in ("Framework", "Resource", "Bundle", "Application")]
    monkeypatch.setenv("SystemRoot", "C:\\Windows")
    monkeypatch.setattr(win.subprocess, "CREATE_NO_WINDOW", 0, raising=False)
    monkeypatch.setattr(win.subprocess, "check_output", lambda *a, **kw: json.dumps(rows).encode())
    apps = win.store_packages()
    observe(monkeypatch, apps, r"C:\Packages\Demo2\app.exe")
    assert not any(a["running"] for a in apps)
    apps = win.store_packages()
    observe(monkeypatch, apps, r"C:\Packages\Demo\bin\app.exe")
    assert [a["kind"] for a in apps if a["running"]] == ["Application"]
    assert all(a["kind"] == a["key"] and "location" not in a for a in apps)


def observe(monkeypatch, rows, path, alive=True):
    proc = SimpleNamespace(pid=42, create_time=lambda: 100, exe=lambda: path, is_running=lambda: alive)
    def processes():
        return [proc]

    processes.cache_clear = lambda: None
    monkeypatch.setattr(win.psutil, "process_iter", processes)
    monkeypatch.setattr(local, "windows_product", lambda _: {"name": "Demo", "version": "2"})
    win.running(rows, set())


def test_shared_icon_does_not_prove_other_apps_or_versions(monkeypatch):
    rows = [dict(name=name, version=version, kind="Desktop", icon=r'"C:\Apps\demo.exe",0')
            for name, version in (("Other", "2"), ("Demo", "1"), ("Demo", ""), ("Demo", "2"))]
    observe(monkeypatch, rows, r"C:\apps\Demo.exe")
    assert not any(row["running"] for row in rows[:-1])
    assert rows[-1]["running"] == [dict(pid=42, executable="demo.exe", started=local.timestamp(100),
                                       method="Executable path, product and version")]
    assert all("icon" not in row for row in rows)


def test_directory_match_requires_live_identity(monkeypatch):
    for alive in (False, True):
        row = dict(name="Demo", version="2", kind="Desktop", location=r"C:\Apps\Demo")
        observe(monkeypatch, [row], r"C:\Apps\Demo\bin\demo.exe", alive)
        assert bool(row["running"]) == alive
