"""Vendor advisories, public-PoC detection, and exploit maturity.

Derived from a vuln's `references`/`aliases` (OSV aggregates GHSA, vendor
advisories, exploit links). Exploit maturity combines KEV (exploited in the
wild) with public-PoC presence.
"""
from __future__ import annotations

_POC_SITES = ("exploit-db.com", "packetstormsecurity", "0day.today", "vulners.com", "metasploit")
_POC_WORDS = ("exploit", "poc", "proof-of-concept", "proof_of_concept")


def advisory_links(vuln: dict) -> list[str]:
    """Vendor / security advisory URLs (OSV reference types ADVISORY / REPORT)."""
    return [r["url"] for r in vuln.get("references", []) if r.get("type") in ("ADVISORY", "REPORT") and r.get("url")]


def has_public_poc(vuln: dict) -> bool:
    for r in vuln.get("references", []):
        url = (r.get("url") or "").lower()
        if r.get("type") == "EXPLOIT":
            return True
        if any(site in url for site in _POC_SITES):
            return True
        if "github.com" in url and any(w in url for w in _POC_WORDS):
            return True
    return False


def maturity(vuln: dict, kev: bool = False) -> str:
    """'active' (exploited in the wild) > 'poc' (public exploit) > 'theoretical'."""
    if kev:
        return "active"
    if has_public_poc(vuln):
        return "poc"
    return "theoretical"
