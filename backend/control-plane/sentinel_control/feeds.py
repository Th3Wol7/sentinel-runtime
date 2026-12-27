"""Live probe of the vulnerability-intelligence feeds, for a status indicator.

A quick reachability check of each upstream feed. We read only response headers
(not the body), with a short timeout, so probing is cheap.
"""
from __future__ import annotations

import urllib.request

# One tiny, well-known request per feed (OSV/EPSS return a single record; KEV we
# only touch for its headers).
FEEDS = {
    "osv": "https://api.osv.dev/v1/vulns/CVE-2020-14343",
    "epss": "https://api.first.org/data/v1/epss?cve=CVE-2020-14343",
    "kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
}


def _reachable(url: str, timeout: float = 2.5) -> bool:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "sentinel-runtime"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # headers only; body not read
            return 200 <= resp.status < 400
    except Exception:
        return False


def probe(prober=_reachable) -> dict:
    """{feed: online?} for OSV, EPSS, CISA KEV."""
    return {name: bool(prober(url)) for name, url in FEEDS.items()}
