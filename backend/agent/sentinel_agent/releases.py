"""Local supervisor for approved, staged agent wheels. Never run by the fleet API."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import venv

from .fleet import release


def python(root):
    return root / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def verify(base, entry):
    root = base / entry["slot"]
    if root.parent != base or root.is_symlink() or not root.is_dir():
        raise ValueError("Invalid slot")
    version = entry["version"]
    release(version)
    approved = json.loads((base / "approved.json").read_bytes())
    if approved.get(version) != entry["sha256"]:
        raise ValueError("Release no longer approved")
    for name, expected in entry["files"].items():
        if hashlib.sha256((root / name).read_bytes()).hexdigest() != expected:
            raise ValueError("Installed package changed")
    check = "from sentinel_agent import __version__, fleet; print(__version__)"
    actual = subprocess.check_output([python(root), "-I", "-c", check], text=True, timeout=30)
    if actual.strip() != version:
        raise ValueError("Installed version mismatch")
    return python(root)


def install(base, version):
    release(version)
    name = f"sentinel_agent-{version}-py3-none-any.whl"
    raw = (base / "ready" / name).read_bytes()
    checksum = hashlib.sha256(raw).hexdigest()
    if json.loads((base / "approved.json").read_bytes()).get(version) != checksum:
        raise ValueError("Release digest mismatch")
    root = Path(tempfile.mkdtemp(prefix="slot-", dir=base))
    wheel = root / name
    wheel.write_bytes(raw)
    venv.create(root, with_pip=True)
    subprocess.run([python(root), "-I", "-m", "pip", "--isolated", "install", "--no-index", "--no-deps",
                    str(wheel)], check=True, timeout=120)
    files = {f.relative_to(root).as_posix(): hashlib.sha256(f.read_bytes()).hexdigest()
             for f in root.rglob("*") if "sentinel_agent" in f.parts and f.is_file() and f.suffix != ".pyc"}
    if not files:
        raise ValueError("Agent files missing")
    return dict(version=version, sha256=checksum, slot=root.name, files=files)


def activate(base, version=None):
    pointer = base / "active.json"
    state = json.loads(pointer.read_bytes()) if pointer.exists() else {}
    current = state.get("current")
    if version is None:
        candidate = state.get("previous")
        if not candidate:
            raise ValueError("No rollback slot")
    else:
        if current and release(version) <= release(current["version"]):
            raise ValueError("Use rollback for the previous version")
        candidate = install(base, version)
    verify(base, candidate)
    with tempfile.NamedTemporaryFile(dir=base, delete=False) as out:
        out.write(json.dumps(dict(current=candidate, previous=current)).encode())
        out.flush()
        os.fsync(out.fileno())
    os.replace(out.name, pointer)
    return candidate["version"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("action", choices=["install", "rollback", "verify"])
    parser.add_argument("version", nargs="?")
    args = parser.parse_args()
    base = args.directory.resolve()
    if bool(args.version) != (args.action == "install"):
        parser.error("Supply a version only for install")
    if args.action == "verify":
        print(verify(base, json.loads((base / "active.json").read_bytes())["current"]))
    else:
        print(activate(base, args.version))


if __name__ == "__main__":
    main()
