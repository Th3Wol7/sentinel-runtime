"""`sentinel-up`: start the whole platform locally with one command, no setup.

Generates and persists local credentials on first run (no environment variables),
serves the dashboard same-origin from the control plane (so there is no CORS and
no address to type), and opens your browser. Works offline and online.

    sentinel-up                     # http://127.0.0.1:8787
    sentinel-up --port 9000
    sentinel-up --data-dir ./state  # where the db + credentials live
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import webbrowser
from pathlib import Path

from .ratelimit import LoginLimiter
from .server import make_server
from .store import Store

BANNER = """
  ============================================================
   Sentinel Runtime - runtime software inventory
  ============================================================
  Dashboard + API :  {url}
  Sign in         :  {user}  /  {pw}
  State directory :  {dir}
{dash_note}
{tools_note}  Press Ctrl+C to stop.
"""


def _load_or_create_config(data_dir: Path) -> dict:
    """Local credentials, generated once and reused — never asked of the user."""
    cfg_path = data_dir / "config.json"
    if cfg_path.exists():
        return json.loads(cfg_path.read_text(encoding="utf-8"))
    cfg = {
        "admin_user": "admin",
        "admin_password": secrets.token_urlsafe(12),
        "admin_token": secrets.token_urlsafe(24),
        "enroll_token": secrets.token_urlsafe(24),
    }
    cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    try:
        os.chmod(cfg_path, 0o600)  # best effort; not supported everywhere
    except OSError:
        pass
    return cfg


def _preflight() -> str:
    """Tell the user up front what optional pieces are missing, instead of a
    silent failure later. Nothing here blocks startup — the dashboard and
    report analysis work without any of it."""
    notes = []
    if not shutil.which("sentinel-memory-parser"):
        notes.append(
            "  NOTE: raw core/minidump parsing needs the memory-parser binary - build it with\n"
            "        cargo build --release --manifest-path backend/memory-parser/Cargo.toml\n"
            "        (analyzing already-generated reports works without it).\n"
        )
    return "".join(notes)


def _find_dashboard() -> str | None:
    """Locate a built dashboard: an override, then the dashboard bundled into the
    installed package (so `pip install` ships the UI), then the repo's frontend/dist."""
    env = os.environ.get("SENTINEL_DASHBOARD_DIR")
    if env and (Path(env) / "index.html").is_file():
        return env
    packaged = Path(__file__).resolve().parent / "_dashboard"
    if (packaged / "index.html").is_file():
        return str(packaged)
    here = Path(__file__).resolve()
    for base in (here, *here.parents):
        candidate = base / "frontend" / "dist" / "index.html"
        if candidate.is_file():
            return str(candidate.parent)
    return None


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="sentinel-up", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8787)
    p.add_argument("--data-dir", default=os.environ.get("SENTINEL_DATA_DIR", "sentinel-data"))
    p.add_argument("--no-browser", action="store_true", help="don't open a browser window")
    args = p.parse_args(argv)

    data_dir = Path(args.data_dir)
    data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    cfg = _load_or_create_config(data_dir)

    store = Store(str(data_dir / "control.db"))
    if not store.get_user(cfg["admin_user"]):
        store.create_user(cfg["admin_user"], cfg["admin_password"], "admin")

    origins = []
    dashboard = _find_dashboard()
    dash_note = (
        "  Serving the built dashboard."
        if dashboard
        else "  NOTE: no built dashboard found — run `npm --prefix frontend run build`,\n"
             "        or `npm --prefix frontend run dev` and open http://localhost:5173."
    )

    httpd = make_server(
        store, cfg["admin_token"], cfg["enroll_token"],
        host=args.host, port=args.port,
        allowed_origins=origins, dashboard_dir=dashboard,
        limiter=LoginLimiter(),
    )
    url = f"http://{args.host}:{httpd.server_port}/"
    origins.extend([url.rstrip("/"), f"http://localhost:{httpd.server_port}"])
    browser_url = url
    if (dashboard and not args.no_browser and args.host == "127.0.0.1"
            and os.getenv("SENTINEL_PRODUCTION") != "1"):
        from importlib.util import find_spec
        if find_spec("psutil"):
            from .local import inspector
            key = secrets.token_urlsafe(32)
            httpd.app.register_blueprint(inspector(key, httpd.server_port))
            browser_url += "#local=" + key
    print(BANNER.format(url=url, user=cfg["admin_user"], pw=cfg["admin_password"],
                        dir=data_dir.resolve(), dash_note=dash_note, tools_note=_preflight()), flush=True)
    if dashboard and not args.no_browser:
        try:
            webbrowser.open(browser_url)
        except Exception:
            pass
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
