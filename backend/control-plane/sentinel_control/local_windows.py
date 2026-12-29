"""Inventory registered software without invoking uninstallers or installer repairs."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess


def store_packages():
    system = Path(os.environ["SystemRoot"]) / "System32"
    shell = system / "WindowsPowerShell/v1.0/powershell.exe"
    script = """
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
Import-Module "$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\Appx\\Appx.psd1"
$packages = @(Get-AppxPackage -PackageTypeFilter Main,Framework,Resource,Bundle |
  Select-Object Name,Version,Publisher,PackageFullName)
ConvertTo-Json -InputObject $packages -Compress
"""
    raw = subprocess.check_output([str(shell), "-NoProfile", "-NonInteractive", "-Command", script],
                                  stderr=subprocess.DEVNULL, timeout=45, creationflags=subprocess.CREATE_NO_WINDOW)
    rows = json.loads(raw.decode("utf-8-sig"))
    return [dict(name=p["Name"], version=str(p["Version"]), publisher=p["Publisher"] or "",
                 source="Appx · current user", key=p["PackageFullName"]) for p in rows]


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
                                   source=source, key=key)
            except OSError:
                warnings.add(source + " · some registrations inaccessible")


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
    rows.sort(key=lambda app: (app["name"].casefold(), app["version"], app["source"], app["key"]))
    return dict(apps=rows, warnings=sorted(warnings))
