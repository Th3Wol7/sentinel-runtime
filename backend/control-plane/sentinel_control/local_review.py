"""One loopback-only workstation review. No history or installer privileges."""
from __future__ import annotations

from collections import Counter
from copy import deepcopy
import json
import os
import platform
from pathlib import Path
import subprocess
import sys
from threading import Event, Lock, Thread
import time

import psutil

from . import local_disk, local_nvd, local_products as products

ERRORS = (OSError, ValueError, KeyError, TypeError, AttributeError, psutil.Error, subprocess.SubprocessError)
FIREWALL = r"""
$ErrorActionPreference='Stop'
$profiles=@(Get-NetConnectionProfile | ForEach-Object {$_.NetworkCategory.ToString()})
$rules=Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Enabled True -Action Allow
foreach($r in $rules){
    $f=$r|Get-NetFirewallPortFilter
    if($f.Protocol -ne 'TCP'){continue}
    $app=($r|Get-NetFirewallApplicationFilter).Program
    if($app -eq 'Any' -and $f.LocalPort -contains 'Any'){continue}
    [pscustomobject]@{profile=$r.Profile.ToString();active=$profiles;app=$app;ports=@($f.LocalPort)
        anyRemote=[bool](($r|Get-NetFirewallAddressFilter).RemoteAddress -contains 'Any')}|ConvertTo-Json -Compress
}
"""


def exposure():
    result = {"firewall": [], "containers": [], "warnings": []}
    windows = os.name == "nt"
    if windows:
        try:
            shell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
            raw = products.run([str(shell), "-NoProfile", "-NonInteractive", "-Command", FIREWALL], 90)
            result["firewall"] = [json.loads(line) for line in raw.splitlines()]
        except ERRORS:
            result["warnings"].append("Firewall rules unavailable.")
    else:
        result["warnings"].append("Firewall rules only inspected on Windows.")
    docker = (Path(os.environ["ProgramFiles"]) / "Docker/Docker/resources/bin/docker.exe"
              if windows else Path("/usr/bin/docker"))
    try:
        host = "npipe:////./pipe/docker_engine" if windows else "unix:///var/run/docker.sock"
        output = products.run([str(docker), "--host", host, "ps", "--format", "{{.Image}}\t{{.Ports}}"])
        for line in output.splitlines():
            image, _, ports = line.partition("\t")
            if "->" in ports:
                result["containers"].append(f"{image} · {ports}")
    except ERRORS:
        result["warnings"].append("Local Docker port inventory unavailable.")
    return result


def rule_matches(path, listeners, rules):
    matches = set()
    for rule in rules:
        if rule["app"] != "Any" and (not path or rule["app"].lower() != path.lower()):
            continue
        for port in listeners:
            if "Any" in rule["ports"] or str(port) in rule["ports"]:
                scope = "any remote address" if rule["anyRemote"] else "restricted scope"
                matches.add(f"TCP {port} · allow on {rule['profile']} · {scope} · "
                            f"active profiles {', '.join(rule['active'])}")
    return sorted(matches)


def identity(row):
    from .local import timestamp
    process = psutil.Process(row["pid"])
    if timestamp(process.create_time()) != row["started"]:
        raise ValueError
    path = process.exe()
    if not path or (sys.platform.startswith("linux") and
                    not os.path.samefile(path, f"/proc/{row['pid']}/exe")):
        raise ValueError
    if not process.is_running():
        raise ValueError
    return path


def product(path):
    from .local import windows_product
    if os.name == "nt":
        return products.windows(path, windows_product(path))
    if sys.platform.startswith("linux") and hasattr(platform, "freedesktop_os_release"):
        return products.linux(path)
    return {}


def enrich(inventory, stop):
    queries = {}
    packages = []
    for info in inventory.values():
        if not info:
            continue
        if info.get("cpe"):
            queries.setdefault(info["cpe"], []).append(info)
        if info.get("ecosystem"):
            packages.append(info)
    for offset in range(0, len(packages), 100):
        batch = packages[offset:offset+100]
        try:
            results = local_disk.check_packages([dict(id=str(i), name=p["origin"], version=p["release"],
                                                      ecosystem=p["ecosystem"]) for i, p in enumerate(batch)])
            for i, info in enumerate(batch):
                info.update(ids=results[str(i)], status="OSV")
        except ERRORS:
            continue
    for i, (cpe, items) in enumerate(queries.items()):
        if stop.is_set() or (i and stop.wait(6.5)):
            break
        try:
            response = local_nvd.vulnerabilities(cpe)
            for info in items:
                info.update(ids=response["items"], status="NVD (partial)" if response["partial"] else "NVD")
        except ERRORS:
            continue


def assessment(item):
    info = item["info"]
    reasons = []
    if any(p.get("listed") for p in item["peers"]):
        reasons.append("DROP match")
    if info.get("advisory"):
        reasons.append("affected version")
    if info.get("ids"):
        reasons.append("advisory candidates")
    if item["listeners"]:
        reasons.append("all-interface listener")
    if "DROP match" in reasons or (info.get("advisory") and item["listeners"]):
        priority = "Urgent"
    elif info.get("advisory"):
        priority = "Update"
    elif reasons:
        priority = "Review"
    else:
        priority = "Observed"
    return dict(item, priority=priority, reasons=reasons)


def summarize(samples, inventory, context, state):
    rows = []
    for item in samples.values():
        path = item["path"]
        info = inventory.get(path, {})
        listeners = sorted(item["listeners"])
        rows.append(assessment(dict(name=item["name"], pid=item["pid"], started=item["started"],
                                    first=item["first"], last=item["last"], info=info, listeners=listeners,
                                    loopback=sorted(item["loopback"]),
                                    rules=rule_matches(path, listeners, context["firewall"]),
                                    peers=deepcopy(list(item["peers"].values())))))
    order = ["Urgent", "Update", "Review", "Observed"]
    rows.sort(key=lambda r: (order.index(r["priority"]), r["name"], r["pid"]))
    peers = [p for row in rows for p in row["peers"]]
    return dict(state, rows=rows, public=len({p["ip"] for p in peers}),
                matches=len({p["ip"] for p in peers if p.get("listed")}),
                priorities=dict(Counter(r["priority"] for r in rows)),
                containers=context["containers"], warnings=context["warnings"])


class Review:
    def __init__(self, reputation):
        self.lock = Lock()
        self.stop = Event()
        self.reputation = reputation
        self.current = {"state": "Ready"}

    def request(self, action):
        with self.lock:
            if action == "start" and self.current["state"] != "Scanning":
                self.stop.clear()
                self.current = {"state": "Scanning", "samples": 0}
                Thread(target=self.collect, daemon=True).start()
            if action == "stop":
                self.stop.set()
            return self.current

    def collect(self):
        try:
            self.sample()
        except Exception:
            with self.lock:
                self.current = dict(self.current, state="Incomplete")

    def sample(self, count=61, interval=5):
        from .local import processes
        samples, inventory = {}, {}
        context = dict(firewall=[], containers=[], warnings=["Checking local services…"])
        state = dict(state="Scanning", network=0, checked=0, skipped=0, sources=[], samples=0)
        pending = Event()

        def check(initial):
            try:
                network = exposure()
                with self.lock:
                    context.update(network)
                enrich(initial, self.stop)
                with self.lock:
                    inventory.update(initial)
            except ERRORS:
                with self.lock:
                    context["warnings"].append("Additional checks failed.")
            finally:
                pending.set()

        start = time.monotonic()
        for i in range(count):
            if i and self.stop.wait(max(0, start + interval*i - time.monotonic())):
                break
            snapshot = processes(set())
            self.reputation.apply(snapshot)
            state.update(samples=i+1, at=snapshot["at"], sources=snapshot["sources"])
            state["network"] += int(snapshot["network"])
            state["checked"] += int(snapshot["network"] and bool(snapshot["sources"]))
            state["skipped"] += snapshot["skipped"]
            for row in snapshot["rows"]:
                key = row["pid"], row["started"], row["name"]
                if key not in samples:
                    path = ""
                    try:
                        path = identity(row)
                        if path not in inventory:
                            details = product(path)
                            if details:
                                details.update(status="Unchecked", ids=[], command=products.update_command(details))
                            inventory[path] = details
                    except ERRORS:
                        pass
                    samples[key] = dict(row, first=snapshot["at"], path=path, listeners=set(), loopback=set(), peers={})
                item = samples[key]
                item["last"] = snapshot["at"]
                item["listeners"].update(row["listeners"])
                item["loopback"].update(row.get("loopback", []))
                for peer in row["peers"]:
                    if peer["public"]:
                        addr = peer["ip"], peer["port"]
                        item["peers"].setdefault(addr, dict(peer, first=snapshot["at"]))
                        item["peers"][addr].update(peer, last=snapshot["at"])
            if not i:
                Thread(target=check, args=(deepcopy(inventory),), daemon=True).start()
            with self.lock:
                self.current = summarize(samples, inventory, context, state)
        pending.wait()
        state["state"] = "Stopped" if self.stop.is_set() else "Finished"
        with self.lock:
            self.current = summarize(samples, inventory, context, state)
