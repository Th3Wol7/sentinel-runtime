"""One disposable process per production analysis. The parent controls admission and timeout."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile

from . import analyze

MAX_UPLOAD = 32 * 1024**2


def execute(artifact, feed, *, source=None, build=None, receipt=None):
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        for name, item in (("capture", artifact), ("source", source), ("build", build)):
            if item is not None:
                if isinstance(item, bytes):
                    (root / name).write_bytes(item)
                else:
                    item.save(root / name)
        (root / "inputs").write_text(json.dumps([feed, receipt]), encoding="utf-8")
        env = {k: os.environ[k] for k in ("PATH", "PYTHONPATH", "SYSTEMROOT", "SENTINEL_AGENT_KEYS")
               if k in os.environ}
        env.update(TMPDIR=folder, TEMP=folder, TMP=folder)
        proc = subprocess.Popen([sys.executable, "-B", "-m", "sentinel_control.isolated", folder],
                                env=env, start_new_session=os.name == "posix")
        try:
            status = proc.wait(timeout=150)
        except subprocess.TimeoutExpired:
            if os.name == "posix":
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            else:
                proc.kill()
            proc.wait()
            raise RuntimeError("Analysis deadline exceeded") from None
        if status or not (root / "result").is_file():
            raise RuntimeError("Analysis failed or exceeded resource limits")
        output = json.loads((root / "result").read_bytes())
        if "error" in output:
            raise ValueError(output["error"])
        return output


def main(root):
    if sys.platform.startswith("linux"):
        import resource
        for limit, amount in ((resource.RLIMIT_AS, 1024**3), (resource.RLIMIT_CPU, 120),
                              (resource.RLIMIT_FSIZE, 128 * 1024**2)):
            resource.setrlimit(limit, (amount, amount))

    def optional(name):
        path = root / name
        return path.read_bytes() if path.exists() else None

    feed, receipt = json.loads((root / "inputs").read_bytes())
    try:
        if not (root / "capture").stat().st_size:
            raise ValueError("Empty capture")
        result = analyze.analyze_bytes((root / "capture").read_bytes(), feed, source=optional("source"),
                                       build=optional("build"), receipt=receipt)
    except (ValueError, TypeError, KeyError):
        result = {"error": "Invalid analysis inputs"}
    with (root / "result").open("w", encoding="utf-8") as out:
        json.dump(result, out, allow_nan=False)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
