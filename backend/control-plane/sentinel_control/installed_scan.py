"""One workstation inventory snapshot. Online checks require explicit opt-in."""
from datetime import datetime, timezone
import re
from threading import Event, Lock, Thread

from . import local_nvd, local_windows
from .local_products import product_details

# Only exact publisher/product pairs may inherit the built-in version rules.
PRODUCTS = {
    ("docker desktop", "docker inc."): "docker desktop.exe",
    ("google chrome", "google llc"): "chrome.exe",
    ("microsoft edge", "microsoft corporation"): "msedge.exe",
    ("windscribe", "windscribe limited"): "windscribeservice.exe",
    ("vmware workstation", "vmware, inc."): "vmware-authd.exe",
}
ORDER = ("Update", "Review", "No matches", "Unchecked")


def identify(name, publisher, version):
    exe = PRODUCTS.get((name, publisher))
    release = version
    if publisher == "postgresql global development group" and name == "postgresql " + version.split(".")[0]:
        exe = "postgres.exe"
        release = re.sub(r"-\d+$", "", version)
    elif publisher == "oracle corporation" and name == "mysql server " + ".".join(version.split(".")[:2]):
        exe = "mysqld.exe"
    elif publisher == "mongodb inc." and re.fullmatch(r"mongodb " + re.escape(version) + r" 2008r2plus ssl \(64 bit\)", name):
        exe = "mongod.exe"
    elif publisher == "python software foundation":
        match = re.fullmatch(r"python (\d+\.\d+\.\d+) \((?:32|64)-bit\)", name)
        if match and version.startswith(match[1] + "150."):
            exe, release = "python.exe", match[1]
    if exe and len(release) <= 64:
        return product_details(exe, release, "Windows registration")
    return {}


def prepare(apps):
    groups = {}
    for app in apps:
        key = (app["name"].strip().lower(), app["publisher"].strip().lower(), app["version"])
        if key not in groups:
            info = identify(*key)
            advisory = info.get("advisory")
            groups[key] = dict(name=app["name"], publisher=app["publisher"], version=app["version"],
                               running=[], registrations=0, cpe=info.get("cpe", ""), ids=[advisory] if advisory else [],
                               action="Update" if advisory else "Unchecked",
                               reason=(f"{advisory} · {info['condition']}" if advisory else
                                       "No matching local rule" if key[2] else "Missing version"))
        row = groups[key]
        row["registrations"] += 1
        for process in app["running"]:
            if process not in row["running"]:
                row["running"].append(process)
    return sorted(groups.values(), key=rank)


def rank(row):
    return (not row["running"], ORDER.index(row["action"]), row["name"].lower(), row["publisher"], row["version"])


def resolve(row, wait):
    cpe = row["cpe"]
    if not cpe:
        if not row["name"].strip() or len(row["name"]) > 128 or not re.fullmatch(r"[\w.+-]{1,128}", row["version"], re.ASCII):
            return dict(row, reason="Missing or unsupported product details")
        wait()
        catalog = local_nvd.catalog(row["name"], row["version"])
        if catalog["partial"] or len(catalog["items"]) != 1:
            return dict(row, reason="No unique NVD identifier")
        cpe = catalog["items"][0]
        if not matches(cpe, row):
            return dict(row, reason="Confirm publisher, platform and product manually")
    wait()
    page = local_nvd.vulnerabilities(cpe)
    status = "NVD candidates" if page["items"] else "No NVD matches"
    if page["partial"]:
        status += " (partial)"
    return dict(row, cpe=cpe, ids=page["items"], reason=status,
                action="Review" if page["items"] else "No matches")


def matches(cpe, row):
    def words(text):
        return re.findall("[a-z0-9]+", text.lower())

    vendor, product, release = cpe.split(":")[3:6]
    publisher = words(row["publisher"])
    if publisher and publisher[-1] in ("inc", "corp", "corporation", "limited", "llc", "ltd"):
        publisher.pop()
    return (bool(publisher) and words(vendor) == publisher and words(product) == words(row["name"])
            and release == row["version"] and cpe.split(":")[10] in ("*", "windows"))


def recommendation(action):
    if action == "Update":
        return "Verify the installed build and update from the publisher. If unsupported, replace it or remove it if no longer needed."
    if action == "Review":
        return "Check the publisher's affected configurations before updating or removing this app."
    if action == "Unchecked":
        return "Verify the product and version manually. Coverage is incomplete."
    return "No matching CVEs returned. This does not establish safety."


class InstalledScan:
    def __init__(self):
        self.lock = Lock()
        self.stop = Event()
        self.rows = []
        self.warnings = []
        self.state = "Ready"
        self.done = 0
        self.started = ""
        self.online = False

    def request(self, action, online=False):
        with self.lock:
            if action == "start" and self.state != "Scanning":
                snapshot = local_windows.inventory()
                self.rows = prepare(snapshot["apps"])
                self.started = datetime.now(timezone.utc).isoformat()
                self.online = online
                self.warnings = snapshot["warnings"]
                self.stop.clear()
                self.done = 0 if online else len(self.rows)
                self.state = "Scanning" if online else "Finished"
                if online:
                    Thread(target=self.check, daemon=True).start()
            if action == "stop":
                self.stop.set()
            return dict(rows=sorted(self.rows, key=rank), warnings=self.warnings, state=self.state, done=self.done,
                        started=self.started, online=self.online,
                        guidance={action: recommendation(action) for action in ORDER})

    def check(self, delay=6.5):
        first = True

        def wait():
            nonlocal first
            if self.stop.wait(0 if first else delay):
                raise InterruptedError
            first = False

        state = "Finished"
        try:
            for index, row in enumerate(self.rows):
                if self.stop.is_set():
                    break
                try:
                    result = resolve(row, wait)
                except (OSError, KeyError, ValueError, TypeError, IndexError):
                    if self.stop.is_set():
                        break
                    result = dict(row, reason="NVD unavailable")
                if row["ids"]:
                    result = dict(result, action="Update", ids=sorted(set(row["ids"] + result["ids"])),
                                  reason=row["reason"] + " · " + result["reason"])
                with self.lock:
                    self.rows[index] = result
                    self.done += 1
        except Exception:
            state = "Incomplete"
        finally:
            with self.lock:
                self.state = "Stopped" if self.stop.is_set() else state
