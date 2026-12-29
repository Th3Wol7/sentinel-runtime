"""Bounded package metadata inventory for a folder chosen on the desktop."""
from __future__ import annotations

from email.parser import BytesHeaderParser
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import threading
import urllib.request


def choose_folder():
    # Tk needs its own main thread. Never take a filesystem path from HTTP.
    code = """
import json, tkinter as tk
from tkinter import filedialog
root = tk.Tk()
root.withdraw()
root.attributes("-topmost", True)
print(json.dumps(filedialog.askdirectory(parent=root, mustexist=True, title="Choose a folder or drive")))
"""
    return json.loads(subprocess.check_output([sys.executable, "-I", "-c", code], timeout=180))


def package(path):
    with path.open("rb") as f:
        raw = f.read(262145)
    if path.name == "METADATA":
        headers = BytesHeaderParser().parsebytes(raw)
        ecosystem, name, version = "PyPI", headers.get("Name"), headers.get("Version")
    else:
        if len(raw) > 262144:
            raise ValueError
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError
        ecosystem, name, version = "npm", data.get("name"), data.get("version")
    if (not isinstance(name, str) or not re.fullmatch(r"(?:@[\w.-]+/)?[\w.-]{1,214}", name, re.ASCII)
            or len(name) > 214 or not isinstance(version, str)
            or not re.fullmatch(r"[a-zA-Z0-9_.+!~-]{1,128}", version)):
        raise ValueError
    identity = json.dumps([ecosystem, name, version]).encode()
    return dict(id=hashlib.sha256(identity).hexdigest(), ecosystem=ecosystem, name=name, version=version,
                path=str(path), copies=1)


class DiskScan:
    def __init__(self):
        self.lock = threading.Lock()
        self.cancel = threading.Event()
        self.state = "Ready"
        self.folder = ""
        self.visited = self.skipped = 0
        self.items = {}

    def start(self):
        with self.lock:
            if self.state in ("Choosing", "Scanning"):
                return False
            self.cancel.clear()
            self.state = "Choosing"
            threading.Thread(target=self.run, daemon=True).start()
            return True

    def status(self):
        with self.lock:
            return dict(state=self.state, folder=self.folder, visited=self.visited, skipped=self.skipped,
                        count=len(self.items), packages=[] if self.state in ("Choosing", "Scanning")
                        else sorted(self.items.values(), key=lambda p: (p["name"], p["version"])))

    def select(self, ids):
        with self.lock:
            if (self.state in ("Choosing", "Scanning") or not isinstance(ids, list) or not 1 <= len(ids) <= 100
                    or not all(isinstance(i, str) and i in self.items for i in ids)):
                raise ValueError
            return [self.items[i] for i in ids]

    def run(self):
        result = "Scan failed. Check folder access and the Python Tk installation."
        try:
            folder = choose_folder()
            if not folder or self.cancel.is_set():
                result = "Cancelled"
                return
            with self.lock:
                self.state = "Scanning"
                self.folder = folder
                self.items = {}
                self.skipped = self.visited = 0
            result = self.walk(Path(folder))
        except (OSError, subprocess.SubprocessError, ValueError):
            pass
        finally:
            with self.lock:
                self.state = result

    def walk(self, root):
        pending = [root]
        device = root.stat().st_dev
        while pending:
            folder = pending.pop()
            self.visited += 1
            try:
                with os.scandir(folder) as entries:
                    for entry in entries:
                        if self.cancel.is_set():
                            return "Stopped early"
                        try:
                            if (entry.is_symlink() or (os.name == "nt" and entry.stat(follow_symlinks=False)
                                    .st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)):
                                self.skipped += 1
                                continue
                            if entry.is_dir(follow_symlinks=False):
                                if os.name == "nt" or entry.stat(follow_symlinks=False).st_dev == device:
                                    pending.append(Path(entry.path))
                                else:
                                    self.skipped += 1
                                continue
                            if not ((entry.name == "METADATA" and folder.name.endswith(".dist-info"))
                                    or (entry.name == "package.json" and (folder.parent.name == "node_modules"
                                        or (folder.parent.name.startswith("@") and folder.parent.parent.name == "node_modules")))):
                                continue
                            if entry.is_file(follow_symlinks=False):
                                item = package(Path(entry.path))
                                previous = self.items.setdefault(item["id"], item)
                                if previous is not item:
                                    previous["copies"] += 1
                                if len(self.items) >= 10000:
                                    return "Stopped at 10,000 distinct versions"
                        except (OSError, ValueError, RecursionError):
                            self.skipped += 1
            except OSError:
                self.skipped += 1
        return "Finished"


def check_packages(packages):
    queries = [{"package": {"name": p["name"], "ecosystem": p["ecosystem"]}, "version": p["version"]}
               for p in packages]
    request = urllib.request.Request("https://api.osv.dev/v1/querybatch", json.dumps({"queries": queries}).encode(),
                                     {"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=15) as response:
        results = json.loads(response.read(4194304))["results"]
    if not isinstance(results, list) or len(results) != len(packages):
        raise ValueError
    matches = {}
    for p, result in zip(packages, results):
        if not isinstance(result, dict) or result.get("next_page_token") or not isinstance(result.get("vulns", []), list):
            raise ValueError
        ids = [v["id"] for v in result.get("vulns", [])]
        if not all(isinstance(i, str) and re.fullmatch(r"[\w.-]{1,128}", i) for i in ids):
            raise ValueError
        matches[p["id"]] = ids
    return matches
