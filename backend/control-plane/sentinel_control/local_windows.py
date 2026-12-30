"""Inventory registered software without invoking uninstallers or installer repairs."""
from __future__ import annotations

import json
import ntpath
import os
from pathlib import Path
import re
import subprocess

import psutil

from .local_products import windows


def store_packages():
    system = Path(os.environ["SystemRoot"]) / "System32"
    shell = system / "WindowsPowerShell/v1.0/powershell.exe"
    script = """
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
Import-Module "$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\Appx\\Appx.psd1"
$packages = @(Get-AppxPackage -PackageTypeFilter Main,Framework,Resource,Bundle |
  Select-Object Name,Version,Publisher,PackageFullName,IsFramework,IsResourcePackage,IsBundle,InstallLocation)
ConvertTo-Json -InputObject $packages -Compress
"""
    raw = subprocess.check_output([str(shell), "-NoProfile", "-NonInteractive", "-Command", script],
                                  stderr=subprocess.DEVNULL, timeout=45, creationflags=subprocess.CREATE_NO_WINDOW)
    rows = json.loads(raw.decode("utf-8-sig"))
    return [dict(name=p["Name"], version=str(p["Version"]), publisher=p["Publisher"] or "",
                 source="Appx · current user", key=p["PackageFullName"], location=p["InstallLocation"] or "",
                 kind="Framework" if p["IsFramework"] else "Resource" if p["IsResourcePackage"]
                 else "Bundle" if p["IsBundle"] else "Application") for p in rows]


def registry_entries(reg, root, flag, source, warnings):
    path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
    try:
        parent = reg.OpenKey(root, path, 0, reg.KEY_READ | flag)
    except FileNotFoundError:
        return
    with parent:
        for i in range(reg.QueryInfoKey(parent)[0]):
            try:
                key = reg.EnumKey(parent, i)
                with reg.OpenKey(parent, key, 0, reg.KEY_READ | flag) as entry:
                    def read(field):
                        try:
                            value = reg.QueryValueEx(entry, field)[0]
                            return value.strip() if isinstance(value, str) else ""
                        except FileNotFoundError:
                            return ""

                    name = read("DisplayName")
                    if name:
                        yield dict(name=name, version=read("DisplayVersion"), publisher=read("Publisher"),
                                   source=source, key=key, kind="Desktop", location=read("InstallLocation"),
                                   icon=read("DisplayIcon"))
            except OSError:
                warnings.add(source + " · some registrations inaccessible")


def local_path(value):
    # Compare strings only. Never open a path supplied by an uninstall record.
    value = value.strip().strip('"')
    if not re.match(r"^[a-zA-Z]:[\\/]", value):
        return ""
    return ntpath.normcase(ntpath.normpath(value))


def running(rows, warnings):
    from .local import timestamp, windows_product

    locations, icons = {}, {}
    for row in rows:
        row["running"] = []
        root = local_path(row.pop("location", ""))
        icon = local_path(re.sub(r",\s*-?\d+$", "", row.pop("icon", "")))
        if row.get("kind") in ("Resource", "Framework", "Bundle"):
            continue
        if len(root) > 3:
            locations.setdefault(root, []).append(row)
        if icon.endswith(".exe"):
            icons.setdefault(icon, []).append(row)

    if not locations and not icons:
        return
    cache = {}
    psutil.process_iter.cache_clear()
    for process in psutil.process_iter():
        if process.pid in (0, os.getpid()):
            continue
        try:
            path = local_path(process.exe())
            if not path:
                continue
            folder = ntpath.dirname(path)
            while folder not in locations and ntpath.dirname(folder) != folder:
                folder = ntpath.dirname(folder)
            candidates = locations.get(folder, []) + icons.get(path, [])
            if not candidates:
                continue
            started = timestamp(process.create_time())
            if not process.is_running():
                continue
            for row in candidates:
                if row["kind"] == "Application":
                    method = "Appx install directory"
                else:
                    if path not in cache:
                        disk = windows_product(path)
                        cache[path] = (disk or {}, windows(path, disk))
                    disk, normalized = cache[path]
                    # Office editions can share the same installer icon and version.
                    names = (disk.get("name", "").casefold(), normalized.get("product", "").casefold())
                    if not row["version"] or row["version"] not in (disk.get("version"), normalized.get("version")):
                        continue
                    if row["name"].casefold() not in names:
                        continue
                    match = "Executable path" if row in icons.get(path, []) else "Install directory"
                    method = match + ", product and version"
                evidence = dict(pid=process.pid, started=started, executable=ntpath.basename(path), method=method)
                if evidence not in row["running"]:
                    row["running"].append(evidence)
        except (psutil.Error, OSError, ValueError):
            warnings.add("Some processes could not be checked for running applications.")


def inventory():
    import winreg as reg

    warnings = set()
    rows = []
    for scope, hive in (("Machine", reg.HKEY_LOCAL_MACHINE), ("Current user", reg.HKEY_CURRENT_USER)):
        # Current-user Uninstall is shared across registry views.
        views = [("native", 0)] if hive == reg.HKEY_CURRENT_USER else [
            ("64-bit", reg.KEY_WOW64_64KEY), ("32-bit", reg.KEY_WOW64_32KEY)]
        for view, flag in views:
            source = f"{scope} · {view}"
            try:
                rows.extend(registry_entries(reg, hive, flag, source, warnings))
            except OSError:
                warnings.add(source + " · registry unavailable")
    try:
        rows.extend(store_packages())
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        warnings.add("Appx packages unavailable")
    running(rows, warnings)
    rows.sort(key=lambda app: (app["name"].casefold(), app["version"], app["source"], app["key"]))
    return dict(apps=rows, warnings=sorted(warnings))
