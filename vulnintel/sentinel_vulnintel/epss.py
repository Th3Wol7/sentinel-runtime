"""Live EPSS (exploit-prediction) scores from FIRST's EPSS API.

EPSS estimates the probability a CVE is exploited in the wild in the next 30
days — a far better prioritization signal than CVSS alone.
"""
from __future__ import annotations

import json
import urllib.parse
import urllib.request

API = "https://api.first.org/data/v1/epss"


def parse(obj: dict) -> dict[str, float]:
    out: dict[str, float] = {}
    for row in obj.get("data", []) or []:
        try:
            out[row["cve"]] = float(row["epss"])
        except (KeyError, ValueError, TypeError):
            continue
    return out


def fetch(cves: list[str], url: str = API, timeout: float = 15) -> dict[str, float]:
    cves = [c for c in cves if c.startswith("CVE-")]
    if not cves:
        return {}
    full = f"{url}?{urllib.parse.urlencode({'cve': ','.join(sorted(set(cves)))})}"
    with urllib.request.urlopen(full, timeout=timeout) as resp:  # noqa: S310 (fixed host)
        return parse(json.load(resp))
