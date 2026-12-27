"""Vendor advisories, public-PoC detection, and exploit maturity.

Derived from a vuln's `references`/`aliases` (OSV aggregates GHSA, vendor
advisories, exploit links). Exploit maturity combines KEV (exploited in the
wild) with public-PoC presence.
"""
from __future__ import annotations

_POC_SITES = ("exploit-db.com", "packetstormsecurity", "0day.today", "vulners.com", "metasploit")
_POC_WORDS = ("exploit", "poc", "proof-of-concept", "proof_of_concept")

# Known advisory feeds, by host/path fragment. OSV often leaves these as plain
# WEB references, so classifying by source recovers advisories a type filter
# would miss. Ordered specific → general.
_ADVISORY_SOURCES: tuple[tuple[str, str], ...] = (
    ("nvd.nist.gov", "NVD"),
    ("cve.mitre.org", "MITRE"),
    ("cve.org", "MITRE"),
    ("access.redhat.com", "Red Hat"),
    ("bugzilla.redhat.com", "Red Hat"),
    ("security-tracker.debian.org", "Debian"),
    ("ubuntu.com/security", "Ubuntu"),
    ("suse.com/security", "SUSE"),
    ("oracle.com/security-alerts", "Oracle"),
    ("security.gentoo.org", "Gentoo"),
    ("security.archlinux.org", "Arch Linux"),
    ("cisa.gov", "CISA"),
    ("kb.cert.org", "CERT/CC"),
    ("snyk.io/vuln", "Snyk"),
)


def _source_for(url: str) -> str | None:
    """Advisory-feed name for a URL, or None if it isn't a known advisory."""
    u = url.lower()
    if "github.com" in u and ("/security/advisories" in u or "/advisories/ghsa" in u or "ghsa-" in u):
        return "GitHub"
    for frag, name in _ADVISORY_SOURCES:
        if frag in u:
            return name
    return None


def advisory_links(vuln: dict) -> list[str]:
    """Advisory URLs: OSV ADVISORY/REPORT references plus any URL from a known
    advisory feed (vendor, distro, NVD, GitHub, CISA), de-duplicated."""
    out: list[str] = []
    seen: set[str] = set()
    for r in vuln.get("references", []):
        url = r.get("url")
        if not url or url in seen:
            continue
        if r.get("type") in ("ADVISORY", "REPORT") or _source_for(url) is not None:
            seen.add(url)
            out.append(url)
    return out


def advisory_sources(vuln: dict) -> list[dict]:
    """Advisory links labelled by feed (e.g. Red Hat, Debian, NVD); untagged
    vendor advisories fall back to 'Vendor advisory'."""
    return [{"url": url, "source": _source_for(url) or "Vendor advisory"} for url in advisory_links(vuln)]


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
