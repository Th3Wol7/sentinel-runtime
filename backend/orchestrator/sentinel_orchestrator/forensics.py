"""Normalize memory-forensics signals into one evidence schema, from either
source:

  * the Rust ``sentinel-memory-parser`` (a *process* capture: core dump,
    minidump, ``/proc`` maps) — anomalies, signature hits, IOCs;
  * Volatility 3 (a *full-system* memory image) — injected regions, hidden
    modules — for the things a single process's address space can't reveal.

Evidence is a plain dict ``{kind, detail, confidence, source}``. The verdict
layer (``assess.py``) consumes these alongside the vulnerability findings and
the timeline. We *wrap* Volatility rather than reimplement it: a from-scratch
kernel-structure parser across OS versions is its decade of work, not ours.
"""
from __future__ import annotations

import json
import shutil
import subprocess

CONFIDENCE_RANK = {"low": 1, "medium": 2, "high": 3}


def _ev(kind: str, detail: str, confidence: str, source: str) -> dict:
    return {"kind": kind, "detail": detail, "confidence": confidence, "source": source}


# ---- process captures: the Rust memory-parser -----------------------------

def from_memory_parser(parsed: dict) -> list[dict]:
    """Map ``sentinel-memory-parser --format json`` output into evidence."""
    out: list[dict] = []
    for a in parsed.get("anomalies", []) or []:
        out.append(_ev(a.get("kind", "anomaly"), a.get("detail", ""),
                       a.get("confidence", "medium"), "memory-parser"))
    for name in parsed.get("signature_hits", []) or []:
        out.append(_ev("signature", f"signature match: {name}", "high", "memory-parser"))
    for ioc in parsed.get("iocs", []) or []:
        # An indicator is a lead, not proof on its own -> low confidence.
        out.append(_ev("ioc", f"{ioc.get('kind')}: {ioc.get('value')}", "low", "memory-parser"))
    return out


# ---- full-system images: Volatility 3 -------------------------------------

# Defaults cover the two highest-value Windows plugins; linux.* analogues
# (malfind, check_modules) slot in the same way.
DEFAULT_PLUGINS = ["windows.malfind.Malfind", "windows.ldrmodules.LdrModules"]


def run_volatility(image: str, plugins: list[str] | None = None,
                   vol: str | None = None, timeout: int = 1800) -> dict | None:
    """Run Volatility 3 plugins on a full-system image, returning
    ``{plugin: rows}``. Returns ``None`` when Volatility isn't installed, so the
    caller falls back to the process-level parser instead of failing."""
    exe = vol or shutil.which("vol") or shutil.which("volatility3") or shutil.which("vol.py")
    if not exe:
        return None
    results: dict = {}
    for plugin in plugins or DEFAULT_PLUGINS:
        try:
            proc = subprocess.run(
                [exe, "-q", "-r", "json", "-f", image, plugin],
                capture_output=True, text=True, timeout=timeout,
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        if proc.returncode == 0 and proc.stdout.strip():
            try:
                results[plugin] = json.loads(proc.stdout)
            except json.JSONDecodeError:
                continue
    return results


def _field(row: dict, *names, default=None):
    """Case/space-insensitive lookup — Volatility column names vary by version."""
    norm = {k.lower().replace(" ", ""): v for k, v in row.items()}
    for n in names:
        v = norm.get(n.lower().replace(" ", ""))
        if v is not None:
            return v
    return default


def from_volatility(results: dict | None) -> list[dict]:
    """Normalize Volatility plugin rows into evidence."""
    out: list[dict] = []
    for plugin, rows in (results or {}).items():
        base = plugin.split(".")[-1].lower()
        for row in rows or []:
            if base == "malfind":
                proc = _field(row, "Process", default="?")
                pid = _field(row, "PID", "Pid", default="?")
                prot = str(_field(row, "Protection", default=""))
                up = prot.upper()
                kind = "rwx" if "WRITE" in up and "EXECUTE" in up else "unbacked_exec"
                out.append(_ev(kind, f"malfind: executable/injected region in {proc} (pid {pid}) [{prot}]",
                               "high", "volatility:malfind"))
            elif base == "ldrmodules":
                # A loaded module missing from one of the three PEB lists is hidden.
                in_load = _field(row, "InLoad", default=True)
                in_init = _field(row, "InInit", default=True)
                in_mem = _field(row, "InMem", default=True)
                if not (in_load and in_init and in_mem):
                    proc = _field(row, "Process", default="?")
                    pid = _field(row, "Pid", "PID", default="?")
                    path = _field(row, "MappedPath", "Path", default="")
                    out.append(_ev("hidden_module", f"ldrmodules: unlinked module in {proc} (pid {pid}) {path}".strip(),
                                   "high", "volatility:ldrmodules"))
    return out
