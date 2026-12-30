"""Read-only desktop inspection. Registered only by the loopback browser launcher."""
from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import json
import os
import re
import secrets
import socket
import threading

from flask import Blueprint, jsonify, request
import psutil

from sentinel_agent import evidence

from . import analyze, local_nvd
from .local_reputation import Reputation
from .local_disk import DiskScan, check_packages


def timestamp(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat()


def processes(watch):
    rows = {}
    skipped = 0
    psutil.process_iter.cache_clear()
    for process in psutil.process_iter():
        if process.pid in (0, os.getpid()):
            continue
        try:
            name = process.name()
            if not name or name.lower().startswith("sentinel-"):
                continue
            rows[process.pid] = dict(pid=process.pid, name=name, started=timestamp(process.create_time()),
                                     peers=[], listeners=[], loopback=[])
        except (psutil.Error, OSError, ValueError):
            skipped += 1
    try:
        connections = psutil.net_connections(kind="tcp")
    except (psutil.Error, OSError):
        connections = None
    for conn in connections or ():
        row = rows.get(conn.pid)
        if not row:
            continue
        if conn.status == psutil.CONN_LISTEN and conn.laddr.ip in ("0.0.0.0", "::"):
            row["listeners"].append(conn.laddr.port)
        elif conn.status == psutil.CONN_LISTEN and ipaddress.ip_address(conn.laddr.ip).is_loopback:
            row["loopback"].append(conn.laddr.port)
        if conn.status == psutil.CONN_ESTABLISHED and conn.raddr:
            ip = ipaddress.ip_address(conn.raddr.ip)
            ip = getattr(ip, "ipv4_mapped", None) or ip
            row["peers"].append(dict(ip=str(ip), port=conn.raddr.port, public=ip.is_global, match=ip in watch))
    return dict(rows=sorted(rows.values(), key=lambda row: (row["name"].lower(), row["pid"])),
                skipped=skipped, network=connections is not None, at=datetime.now(timezone.utc).isoformat())


def windows_product(path):
    """Read the on-disk version resource, without running the selected binary."""
    if os.name != "nt" or not re.match(r"^[A-Za-z]:\\", path):
        return None
    import ctypes as ct

    if ct.windll.kernel32.GetDriveTypeW(path[:3]) != 3:  # fixed local disk
        return None
    api = ct.WinDLL("version.dll", winmode=0x800)
    size = api.GetFileVersionInfoSizeW(path, None)
    if not 0 < size <= 1048576:
        return None
    buffer = ct.create_string_buffer(size)
    if not api.GetFileVersionInfoW(path, 0, size, buffer):
        return None

    def query(field, unit):
        address, length = ct.c_void_p(), ct.c_uint()
        if not api.VerQueryValueW(buffer, field, ct.byref(address), ct.byref(length)):
            return b""
        start = (address.value or 0) - ct.addressof(buffer)
        end = start + length.value * unit
        return buffer[start:end] if 0 <= start < end <= size else b""

    languages = query(r"\VarFileInfo\Translation", 1)
    for offset in range(0, len(languages) - 3, 4):
        lang = languages[offset:offset + 2][::-1].hex()
        page = languages[offset + 2:offset + 4][::-1].hex()
        prefix = f"\\StringFileInfo\\{lang}{page}\\"
        fields = [query(prefix + key, 2).decode("utf-16-le", "replace").strip("\0 ")[:128]
                  for key in ("ProductName", "ProductVersion")]
        if all(fields):
            return dict(name=fields[0], version=fields[1])
    return None


def capture(pid, started):
    if type(pid) is not int or not 0 < pid <= 2**31 - 1 or pid == os.getpid():
        raise ValueError
    process = psutil.Process(pid)
    name = process.name()
    if timestamp(process.create_time()) != started or name.lower().startswith("sentinel-"):
        raise ValueError
    paths = sorted({m.path for m in process.memory_maps()
                    if re.search(r"\.(dll|pyd|dylib|node|so(?:\.\d+)*)$", m.path, re.I)})
    try:
        executable = process.exe()
        product = windows_product(executable)
    except (psutil.Error, OSError):
        executable, product = "", None
    if not process.is_running() or process.name() != name:
        raise ValueError
    target = dict(system=socket.gethostname(), process=name, pid=pid, started_at=started)
    target["instance_id"] = evidence.digest(target)
    raw = json.dumps(dict(target=target, acquired_at=datetime.now(timezone.utc).isoformat(),
                          executable=executable, disk_product=product, shared_objects=paths, observation="process_mappings"), sort_keys=True)
    return dict(raw=raw, executable=executable, product=product, report=analyze.analyze_bytes(raw.encode(), analyze.default_feed()))


def inspector(key, port):
    api = Blueprint("local", __name__, url_prefix="/v1/local")
    host = f"127.0.0.1:{port}"
    disk = DiskScan()
    reputation = Reputation()
    from .local_review import Review
    review = Review(reputation)
    from .installed_scan import InstalledScan
    installed_scan = InstalledScan()
    busy = threading.Lock()

    @api.before_request
    def authorize():
        if (request.remote_addr != "127.0.0.1" or request.host != host
                or request.headers.get("Origin") != "http://" + host
                or not secrets.compare_digest(request.headers.get("Authorization", "").encode(),
                                              ("Bearer " + key).encode())):
            return jsonify(error="Reopen Sentinel from the launcher."), 403
        if not request.is_json or not 0 < (request.content_length or 0) <= 512000 or not isinstance(request.json, dict):
            return jsonify(error="Invalid local request."), 400

    @api.after_request
    def private(response):
        response.headers["Cache-Control"] = "no-store"
        return response

    @api.post("/review")
    def workstation_review():
        action = request.json.get("action")
        if action not in ("start", "status", "stop"):
            return jsonify(error="Unknown review action."), 400
        return jsonify(review.request(action))

    @api.post("/processes")
    def snapshot():
        lines = request.json.get("watch", "")
        if not isinstance(lines, str):
            return jsonify(error="Expected an IP list."), 400
        try:
            watch = {ipaddress.ip_address(s.strip()) for s in lines.splitlines() if s.strip()}
        except ValueError:
            return jsonify(error="Use one IPv4 or IPv6 address per line."), 400
        with busy:
            result = processes(watch)
        result["windows"] = os.name == "nt"
        if request.json.get("reputation") is True:
            reputation.apply(result)
        return jsonify(result)

    @api.post("/installed")
    def installed():
        if os.name != "nt":
            return jsonify(error="Windows registrations require a Windows launcher."), 400
        from .local_windows import inventory
        return jsonify(inventory())

    @api.post("/installed-scan")
    def scan_installed():
        if os.name != "nt":
            return jsonify(error="Windows registrations require a Windows launcher."), 400
        action = request.json.get("action")
        if action not in ("start", "status", "stop"):
            return jsonify(error="Unknown installed scan action."), 400
        return jsonify(installed_scan.request(action, request.json.get("online") is True))

    @api.post("/capture")
    def collect():
        try:
            return jsonify(capture(request.json.get("pid"), request.json.get("started")))
        except (psutil.Error, OSError, ValueError, NotImplementedError):
            return jsonify(error="Process changed, exited or mappings are unavailable. Refresh and select again."), 409

    @api.post("/scan")
    def scan():
        action = request.json.get("action")
        if action == "start":
            if not disk.start():
                return jsonify(error="A scan is already running."), 409
        elif action == "cancel":
            disk.cancel.set()
        elif action != "status":
            return jsonify(error="Unknown scan action."), 400
        return jsonify(disk.status())

    @api.post("/advisories")
    def advisories():
        try:
            packages = disk.select(request.json.get("ids"))
        except ValueError:
            return jsonify(error="Select up to 100 current packages."), 400
        try:
            return jsonify(check_packages(packages))
        except (ValueError, OSError, TypeError, KeyError):
            return jsonify(error="OSV unavailable or incomplete. Packages remain unchecked."), 502

    @api.post("/nvd")
    def nvd():
        body = request.json
        try:
            if "cpe" in body:
                return jsonify(local_nvd.vulnerabilities(body["cpe"]))
            return jsonify(local_nvd.catalog(body.get("name"), body.get("version")))
        except (OSError, KeyError, ValueError, TypeError):
            return jsonify(error="NVD unavailable or unsupported product details. Review the publisher's advisories."), 502

    return api
