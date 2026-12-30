"""Local product attribution without executing observed binaries."""
import os
from pathlib import Path
import platform
import re
import subprocess

from packaging.version import Version

# File name, expected resource name, NVD identity and update package.
PRODUCTS = {
    "postgres.exe": ("PostgreSQL", "postgresql:postgresql", "PostgreSQL.PostgreSQL"),
    "mongod.exe": ("MongoDB", "mongodb:mongodb", "MongoDB.Server"),
    "mysqld.exe": ("MySQL Server", "oracle:mysql", "Oracle.MySQL"),
    "com.docker.backend.exe": ("Docker Desktop Backend", "docker:desktop", "Docker.DockerDesktop"),
    "docker desktop.exe": ("Docker Desktop", "docker:desktop", "Docker.DockerDesktop"),
    "windscribeservice.exe": ("WindscribeService", "windscribe:windscribe", "Windscribe.Windscribe"),
    "python.exe": ("Python", "python:python", "Python.Python"),
    "chrome.exe": ("Google Chrome", "google:chrome", "Google.Chrome"),
    "msedge.exe": ("Microsoft Edge", "microsoft:edge_chromium", "Microsoft.Edge"),
    "firefox.exe": ("Firefox", "mozilla:firefox", "Mozilla.Firefox"),
    "vmware-authd.exe": ("VMware Workstation", "vmware:workstation", ""),
}

# Publisher ranges supplement incomplete CPE coverage.
FIXES = {
    "postgresql:postgresql": ("18.0", "18.2", "CVE-2026-2006"),
    "mongodb:mongodb": ("8.0.0", "8.0.17", "CVE-2025-14847"),
    "docker:desktop": ("4.25", "4.44.3", "CVE-2025-9074"),
    "python:python": ("3.12.0", "3.12.6", "CVE-2024-7592"),
}
EXACT = {
    ("oracle:mysql", "8.2.0"): "CVE-2024-20963",
    ("windscribe:windscribe", "2.9.9"): "CVE-2024-6141",
    ("vmware:workstation", "25.0.0 build-24995812"): "CVE-2026-22722",
}


def mysql(path):
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\MySQL AB") as parent:
        for i in range(winreg.QueryInfoKey(parent)[0]):
            with winreg.OpenKey(parent, winreg.EnumKey(parent, i)) as key:
                root = winreg.QueryValueEx(key, "Location")[0]
                if os.path.normcase(os.path.join(root, "bin", "mysqld.exe")) == os.path.normcase(path):
                    return dict(name="MySQL Server", version=winreg.QueryValueEx(key, "Version")[0])


def windows(path, disk):
    exe = os.path.basename(path).lower()
    source = "Windows file resource"
    if exe == "mysqld.exe" and not disk:
        disk = mysql(path)
        source = "MySQL registry installation path"
    if not disk or exe not in PRODUCTS:
        return {}
    name = PRODUCTS[exe][0]
    aliases = {"windscribeservice.exe": "Windscribe", "docker desktop.exe": "Docker Desktop Launcher"}
    if (disk["name"] not in (name, aliases.get(exe, name))
            and not (exe == "mongod.exe" and disk["name"].startswith("MongoDB "))):
        return {}
    return product_details(exe, disk["version"], source)


def product_details(exe, version, source):
    name, product, package = PRODUCTS[exe]
    if product == "docker:desktop" and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", version):
        version = version.rsplit(".", 1)[0]
    fixed = EXACT.get((product, version))
    condition = f"{name} exactly {version}" if fixed else ""
    cpe = ""
    if re.fullmatch(r"\d+(?:\.\d+){1,3}", version):
        if product in FIXES:
            start, end, advisory = FIXES[product]
            if Version(start) <= Version(version) < Version(end):
                fixed = advisory
                condition = f"{name} {start} up to but excluding {end}"
        target = "windows" if product in ("docker:desktop", "windscribe:windscribe") else "*"
        cpe = f"cpe:2.3:a:{product}:{version}:*:*:*:*:{target}:*:*"
        if exe == "postgres.exe":
            package += "." + version.split(".")[0]
        if exe == "python.exe":
            package += "." + ".".join(version.split(".")[:2])
    elif not fixed:
        return {}
    return dict(product=name.replace(" Backend", ""), version=version, source=source,
                advisory=fixed, condition=condition, cpe=cpe, package=package, manager="winget")


def run(args, timeout=10):
    return subprocess.run(args, capture_output=True, check=True, timeout=timeout,
                          text=True, errors="replace").stdout.strip()


def linux(path):
    if not Path("/usr/bin/dpkg-query").is_file() or not re.fullmatch(r"/[\w./+-]+", path):
        return {}
    try:
        owner = run(["/usr/bin/dpkg-query", "-S", path])
    except subprocess.CalledProcessError:
        # Merged /usr systems may retain pre-merge paths in package metadata.
        if not path.startswith(("/usr/bin/", "/usr/sbin/")) or not os.path.samefile(path, path[4:]):
            return {}
        path = path[4:]
        owner = run(["/usr/bin/dpkg-query", "-S", path])
    package, _, actual = owner.partition(": ")
    if actual != path or not re.fullmatch(r"[a-z0-9][a-z0-9+.-]+(?::[a-z0-9-]+)?", package):
        return {}
    fmt = "-f=${binary:Package} ${Version} ${source:Package} ${source:Version}"
    binary, version, source, release = run(["/usr/bin/dpkg-query", "-W", fmt, package]).split()
    distro = platform.freedesktop_os_release()
    ecosystem = ""
    if distro["ID"] == "debian" and distro.get("VERSION_ID", "").isdigit():
        ecosystem = "Debian:" + distro["VERSION_ID"]
    if (distro["ID"] == "ubuntu" and "LTS" in distro.get("VERSION", "")
            and re.fullmatch(r"\d{2}\.\d{2}", distro.get("VERSION_ID", ""))):
        ecosystem = "Ubuntu:" + distro["VERSION_ID"] + ":LTS"
    return dict(product=binary, version=version, source="dpkg file owner", package=binary, manager="apt",
                ecosystem=ecosystem, origin=source, release=release)


def update_args(info):
    package = info.get("package")
    if not package:
        return []
    if info["manager"] == "apt":
        if re.fullmatch(r"[a-z0-9][a-z0-9+.-]+(?::[a-z0-9-]+)?", package):
            return ["/usr/bin/sudo", "/usr/bin/apt-get", "install", "--only-upgrade", "--", package]
        return []
    if package in ("Oracle.MySQL", "MongoDB.Server"):
        return ["winget", "show", "--id", package, "--exact", "--source", "winget", "--versions"]
    return ["winget", "upgrade", "--id", package, "--exact", "--source", "winget"]


def update_command(info):
    return " ".join(update_args(info))
