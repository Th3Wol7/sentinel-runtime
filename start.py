"""Build the local dashboard and run it with a private Python environment."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
UI = ROOT / "frontend"
ENV = ROOT / ".sentinel-local"
PYTHON = ENV / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def prepare(name, files, run):
    marker = ENV / name
    stamp = hashlib.sha256()
    for file in sorted(files):
        stamp.update(str(file.relative_to(ROOT)).encode())
        stamp.update(file.read_bytes())
    if not marker.exists() or marker.read_text() != stamp.hexdigest():
        run()
        marker.write_text(stamp.hexdigest())


def install(packages):
    print("Preparing the local service...", flush=True)
    uv = shutil.which("uv")
    command = [uv, "pip", "install", "--python", str(PYTHON)] if uv else [str(PYTHON), "-m", "pip", "install"]
    for package in packages:
        command.extend(["-e", package + ("[local]" if package.endswith("/control-plane") else "")])
    subprocess.run(command, check=True)


def build(assets):
    npm = shutil.which("npm.cmd" if os.name == "nt" else "npm")
    if not npm:
        raise SystemExit("Install Node.js 22.14 or newer with npm, then launch Sentinel again.")
    print("Building the dashboard...", flush=True)
    # Use a private copy so launching never replaces a developer's node_modules or dist.
    target = ENV / "frontend"
    for folder in ("src", "public"):
        if (target / folder).exists():
            shutil.rmtree(target / folder)
    for file in assets:
        dest = target / file.relative_to(UI)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(file, dest)
    if not (target / "node_modules/.bin/vite").exists():
        (ENV / "npm.sha").unlink(missing_ok=True)
    prepare("npm.sha", [UI / "package.json", UI / "package-lock.json"],
            lambda: subprocess.run([npm, "ci"], cwd=target, check=True))
    subprocess.run([npm, "run", "build"], cwd=target, check=True)


def main():
    os.chdir(ROOT)
    if sys.version_info < (3, 10):
        raise SystemExit("Use Python 3.10 or newer to launch Sentinel.")
    if not PYTHON.exists():
        import venv
        venv.create(ENV, with_pip=not shutil.which("uv"))
        (ENV / "service.sha").unlink(missing_ok=True)
    service = [ROOT / "requirements.txt", Path(__file__).resolve()]
    packages = [line.strip() for line in service[0].read_text().splitlines() if line.startswith("./backend/")]
    service.extend(ROOT / package / "pyproject.toml" for package in packages)
    prepare("service.sha", service, lambda: install(packages))
    if sys.argv[1:2] == ["--update"]:
        return subprocess.call([str(PYTHON), "-I", "-m", "sentinel_control.local_update", *sys.argv[2:]])
    dashboard = ENV / "frontend/dist"
    if not (dashboard / "index.html").is_file():
        (ENV / "ui.sha").unlink(missing_ok=True)
    assets = [f for folder in (UI / "src", UI / "public") for f in folder.rglob("*") if f.is_file()]
    assets += [f for f in UI.iterdir() if f.suffix in {".json", ".html", ".ts"}]
    prepare("ui.sha", assets, lambda: build(assets))
    if sys.argv[1:] == ["--prepare"]:
        return 0
    os.environ["SENTINEL_DASHBOARD_DIR"] = str(dashboard)
    os.environ.setdefault("SENTINEL_DATA_DIR", str(Path.home() / ".sentinel" / "local"))
    try:
        return subprocess.call([str(PYTHON), "-I", "-m", "sentinel_control.launch", "--port", "0", *sys.argv[1:]])
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
