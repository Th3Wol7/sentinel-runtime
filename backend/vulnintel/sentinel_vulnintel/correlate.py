"""Correlate components (any ecosystem) with CVEs and enrich with EPSS + KEV."""
from __future__ import annotations

from . import advisories, osv


def enrich(
    components: list[dict],
    feed: dict | None = None,
    online: bool = False,
    epss: dict[str, float] | None = None,
    kev: set[str] | None = None,
) -> list[dict]:
    """Each component is {name, version, ecosystem}. Returns one row per CVE,
    enriched with the EPSS score and KEV flag (both injected, so this stays
    pure and testable; the CLI does the fetching)."""
    epss = epss or {}
    kev = kev or set()
    rows: list[dict] = []
    for c in components:
        name, version, ecosystem = c["name"], c.get("version", ""), c.get("ecosystem", "PyPI")
        vulns = osv.query(name, version, ecosystem) if online else osv.match_offline(name, version, ecosystem, feed or {})
        for v in vulns:
            cve = v["id"]
            kev_flag = cve in kev or bool(v.get("kev", False))
            rows.append(
                {
                    "name": name,
                    "version": version,
                    "ecosystem": ecosystem,
                    "cve": cve,
                    "summary": v.get("summary", ""),
                    "severity": v.get("severity", "MEDIUM"),
                    "epss": round(epss.get(cve, float(v.get("epss", 0.0))), 4),
                    "kev": kev_flag,
                    "advisories": advisories.advisory_links(v),
                    "advisory_sources": advisories.advisory_sources(v),
                    "poc": advisories.has_public_poc(v),
                    "maturity": advisories.maturity(v, kev_flag),
                }
            )
    # KEV first, then public-PoC, then EPSS.
    _rank = {"active": 2, "poc": 1, "theoretical": 0}
    rows.sort(key=lambda r: (_rank[r["maturity"]], r["epss"]), reverse=True)
    return rows


def all_cves(rows: list[dict]) -> list[str]:
    return sorted({r["cve"] for r in rows if r["cve"].startswith("CVE-")})
