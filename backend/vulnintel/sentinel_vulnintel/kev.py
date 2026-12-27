"""CISA Known Exploited Vulnerabilities (KEV) catalog.

A CVE on the KEV list is confirmed exploited in the wild — the strongest "fix
this now" signal there is.
"""
from __future__ import annotations

import json
import urllib.request

CATALOG = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def parse(obj: dict) -> set[str]:
    return {v["cveID"] for v in obj.get("vulnerabilities", []) or [] if v.get("cveID")}


def fetch(url: str = CATALOG, timeout: float = 20) -> set[str]:
    with urllib.request.urlopen(url, timeout=timeout) as resp:  # noqa: S310 (fixed host)
        return parse(json.load(resp))
