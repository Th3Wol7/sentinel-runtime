"""Terminal handoff for a selected live process. No shell or HTTP installation route."""
import argparse
import os
from pathlib import Path
import subprocess
import sys

from .local import processes
from .local_products import update_args
from .local_review import ERRORS, identity, product


def resolve(pid, started):
    row = next((r for r in processes(set())["rows"] if r["pid"] == pid and r["started"] == started), None)
    if not row:
        raise ValueError("Process changed")
    path = identity(row)
    info = product(path)
    args = update_args(info)
    if not args:
        raise ValueError("No managed update")
    if args[0] == "winget":
        args[0] = str(Path(os.environ["LOCALAPPDATA"]) / "Microsoft/WindowsApps/winget.exe")
    return path, info, args


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pid", type=int)
    parser.add_argument("started")
    args = parser.parse_args()
    try:
        before = resolve(args.pid, args.started)
        path, info, command = before
        print(f"Observed {info['product']} {info['version']} at {path!r}")
        print(" ".join(command))
        if command[1] == "show":
            print("Review versions with the database administrator. No database migration will run.")
            return subprocess.call(command)
        if not sys.stdin.isatty():
            return 1
        print("This updates the installed package, potentially affecting other applications. "
              "Verify the package, backups and downtime first.")
        if input("Type the exact package ID to proceed (" + info["package"] + "): ") != info["package"]:
            return 1
        if resolve(args.pid, args.started) != before:
            raise ValueError("Observation changed")
        code = subprocess.call(command)
        if not code:
            print("Package manager finished. Restart the application and rescan to verify.")
        return code
    except ERRORS + (EOFError,):
        print("Update unavailable. Refresh the scan and check the package manager.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
