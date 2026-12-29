"""Standard-library collector. Freeze workload evidence before inspecting installation metadata."""
import os
import sys

# Distinguish restarts even with a reused PID, coarse clock or hidden host metadata.
_PROCESS_TOKEN = os.urandom(16).hex()


def _started_at(pid="self"):
    from datetime import datetime, timezone
    from pathlib import Path

    try:
        if sys.platform.startswith("linux"):
            boot = next(line for line in Path("/proc/stat").read_text().splitlines() if line.startswith("btime "))
            ticks = int(Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19])
            epoch = int(boot.split()[1]) + ticks / os.sysconf("SC_CLK_TCK")
        elif sys.platform == "win32":
            import ctypes
            times = [ctypes.c_ulonglong() for _ in range(4)]
            if not ctypes.windll.kernel32.GetProcessTimes(ctypes.c_void_p(-1), *(ctypes.byref(t) for t in times)):
                return None
            epoch = times[0].value / 10_000_000 - 11644473600
        else:
            return None
        return datetime.fromtimestamp(epoch, timezone.utc).isoformat()
    except (OSError, ValueError, StopIteration, IndexError, OverflowError):
        return None


def _target():
    import hashlib
    import re
    import socket
    from pathlib import Path

    container = os.environ.get("SENTINEL_CONTAINER_ID")
    if not container and sys.platform.startswith("linux"):
        try:
            match = re.search(r"\b[0-9a-f]{64}\b", Path("/proc/self/cgroup").read_text())
            container = match.group() if match else None
        except OSError:
            pass
    system, pid, started = socket.gethostname(), os.getpid(), _started_at()
    identity = repr((_PROCESS_TOKEN, system, pid, started, container)).encode()
    return {"system": system, "process": Path(sys.argv[0]).name or "python", "pid": pid,
            "started_at": started, "container_id": container or None,
            "instance_id": hashlib.sha256(identity).hexdigest()}


def _observe(workload, origins, coverage):
    import importlib
    import threading
    from datetime import datetime, timezone

    pid = os.getpid()
    threads = set()
    active = True
    supports_threads = hasattr(threading, "getprofile")
    previous_thread = threading.getprofile() if supports_threads else None
    coverage.update(scope="calling and newly started Python threads" if supports_threads else "calling thread",
                    excluded=["pre-existing worker threads", "other processes", "unobserved native calls"],
                    started_at=datetime.now(timezone.utc).isoformat())

    executed, dynamic = set(), set()
    import_code = importlib.import_module.__code__

    def profile(frame, event, arg):
        if not active or os.getpid() != pid:
            sys.setprofile(previous_thread)
            return
        threads.add(threading.get_ident())
        if event == "return" and frame.f_code is import_code and isinstance(arg, type(sys)):
            dynamic.add(arg.__name__)
        if event == "call":
            module = frame.f_globals.get("__name__")
            if isinstance(module, str) and module:
                code = frame.f_code
                executed.add(f"{module}.{getattr(code, 'co_qualname', code.co_name)}")
                if module != "__main__" and not code.co_filename.startswith("<"):
                    origins.setdefault(module.split(".")[0], set()).add(code.co_filename)
        elif event == "c_call":
            module = getattr(arg, "__module__", None)
            if module and getattr(arg, "__qualname__", None):
                executed.add(f"{module}.{arg.__qualname__}")

    previous = sys.getprofile()
    if supports_threads:
        threading.setprofile(profile)
    sys.setprofile(profile)
    try:
        workload()
        if sys.getprofile() is not profile:
            raise RuntimeError("Workload replaced the capture profiler")
    finally:
        active = False
        sys.setprofile(previous)
        if supports_threads:
            threading.setprofile(previous_thread)
    coverage.update(threads_observed=len(threads), ended_at=datetime.now(timezone.utc).isoformat())
    return sorted(n for n in executed if not n.startswith(("__main__.", "sentinel_agent.capture."))), sorted(dynamic)


def _ownership(origins):
    import base64
    import hashlib
    import re
    from importlib import metadata
    from pathlib import Path

    paths = {Path(p).resolve() for files in origins.values() for p in files}
    basenames = {p.name for p in paths}
    versions, claims, invalid = {}, {}, set()
    for dist in metadata.distributions():
        name = dist.metadata.get("Name")
        if not name:
            continue
        name = re.sub(r"[-_.]+", "-", name).lower()
        version = dist.version or "unknown"
        if name in versions and versions[name] != version:
            raise ValueError(f"Multiple installed versions of {name}")
        versions[name] = version
        for entry in dist.files or ():
            if entry.name not in basenames:
                continue
            try:
                path = Path(dist.locate_file(entry)).resolve()
            except (OSError, TypeError, RuntimeError):
                continue
            if path not in paths or not path.is_file():
                continue
            try:
                digest = hashlib.sha256(path.read_bytes())
            except OSError:
                continue
            if entry.hash and entry.hash.mode == "sha256":
                actual = base64.urlsafe_b64encode(digest.digest()).rstrip(b"=").decode()
                if entry.hash.value != actual:
                    invalid.add(path)
                    continue
            claims.setdefault(path, {})[name] = {"file": str(entry), "sha256": digest.hexdigest(),
                                                 "hash_checked": bool(entry.hash and entry.hash.mode == "sha256")}
    owners, proof = {}, {}
    for module, files in sorted(origins.items()):
        sources = sorted({Path(f).resolve() for f in files})
        candidates = {n for p in sources for n in claims.get(p, {})}
        if len(candidates) != 1 or any(p not in claims or p in invalid for p in sources):
            continue
        owner, = candidates
        owners.setdefault(owner, []).append(module)
        proof[module] = [claims[p][owner] for p in sources]
    return versions, owners, proof


def snapshot(workload=None):
    if any(name in sys.modules for name in ("sentinel_agent.cli", "sentinel_agent.fleet", "sentinel_control.server",
                                             "sentinel_orchestrator.cli")):
        raise ValueError("Collector processes are not workload targets")
    origins = {}
    coverage = {"scope": "inventory only"}
    executed, dynamic = _observe(workload, origins, coverage) if workload is not None else ([], [])
    modules = set()
    for name, module in list(sys.modules.items()):
        if not name or module is None or name in (
            "__main__", "sentinel_agent", "sentinel_agent.capture", "sentinel_agent.hostcontext"
        ):
            continue
        # Some packages register aliases for other distributions in sys.modules.
        if isinstance(module, type(sys)) and vars(module).get("__name__") != name:
            continue
        top = name.split(".")[0]
        modules.add(top)
        path = vars(module).get("__file__") if isinstance(module, type(sys)) else None
        if isinstance(path, str) and path and not path.startswith("<"):
            origins.setdefault(top, set()).add(path)

    from datetime import datetime, timezone
    if __package__:
        from . import hostcontext
    else:
        hostcontext = _context

    acquired = datetime.now(timezone.utc).isoformat()
    for module in set(origins) - modules - {fn.split(".")[0] for fn in executed}:
        del origins[module]
    versions, aliases, files = _ownership(origins)
    return {"execution_coverage": coverage, "observation": "python_profile" if workload is not None else "snapshot",
            "executed": executed, "dynamic_imports": dynamic, "context": hostcontext.collect(),
            "target": _target(),
            "acquired_at": acquired, "inventory": True, "python_version": sys.version.split()[0],
            "distributions": sorted(versions), "versions": versions, "module_files": files,
            "imports_by_distribution": aliases, "python_top_level": sorted(modules)}


def monitor(directory, interval=30):
    """Use as a context manager around a cooperating application."""
    import contextlib
    import threading
    from pathlib import Path

    @contextlib.contextmanager
    def sampling():
        if interval <= 0 or not Path(directory).is_dir():
            raise ValueError("Expected a directory and positive sample interval")
        stop = threading.Event()
        errors = []

        def sample():
            publish(Path(directory) / (os.urandom(16).hex() + ".json"))

        def poll():
            while not stop.wait(interval):
                try:
                    sample()
                except Exception as exc:
                    errors.append(exc)
                    return

        sample()
        thread = threading.Thread(target=poll, daemon=True)
        thread.start()
        try:
            yield
        finally:
            stop.set()
            thread.join()
        if errors:
            raise errors[0]
        sample()

    return sampling()


def publish(path, workload=None):
    """Atomically replace one operator-selected fleet file after a cooperative capture."""
    result = snapshot(workload)
    import json
    import tempfile

    out = tempfile.NamedTemporaryFile(dir=os.path.dirname(os.path.abspath(path)), delete=False)
    try:
        with out:
            out.write(json.dumps(result, sort_keys=True).encode())
        os.replace(out.name, path)
    finally:
        if os.path.exists(out.name):
            os.unlink(out.name)


if __name__ == "__main__":
    import hostcontext as _context
    del sys.modules["hostcontext"]

    destination, script = sys.argv[1:3]
    sys.argv = sys.argv[2:]
    script = os.path.abspath(script)
    sys.path[0] = os.path.dirname(script)
    with open(script, "rb") as source:
        program = compile(source.read(), script, "exec")
    main = type(sys)("__main__")
    main.__file__ = script
    sys.modules["__main__"] = main

    def run():
        try:
            exec(program, vars(main))
        except SystemExit as exc:
            if exc.code not in (None, 0):
                raise

    result = snapshot(run)
    import json
    with open(destination, "x", encoding="utf-8") as stream:
        json.dump(result, stream, sort_keys=True)
