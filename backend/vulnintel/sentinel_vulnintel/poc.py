"""Public exploit / PoC lookup from an external index (by CVE).

Complements the reference-heuristic in `advisories`: point `--poc-url` at any feed
that maps CVE -> PoC presence (e.g. a mirror of nomi-sec/PoC-in-GitHub or an
internal exploit tracker). Accepts a `{cve: [...]}` map or a `[{cve: ...}]` list.
"""
from __future__ import annotations

import json
import urllib.request


def parse(obj) -> set[str]:
    if isinstance(obj, dict):
        return {cve for cve, v in obj.items() if v and cve.startswith("CVE-")}
    if isinstance(obj, list):
        return {e.get("cve") for e in obj if isinstance(e, dict) and str(e.get("cve", "")).startswith("CVE-")}
    return set()


def fetch(cves: list[str], url: str, timeout: float = 15) -> set[str]:
    """Return the subset of `cves` with a public PoC per the index at `url`."""
    with urllib.request.urlopen(url, timeout=timeout) as resp:  # noqa: S310 (operator URL)
        known = parse(json.load(resp))
    return {c for c in cves if c in known}
