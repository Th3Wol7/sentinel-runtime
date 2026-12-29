"""OSV.dev correlation across ecosystems (PyPI, Go, npm, NuGet, Maven, ...).

OSV speaks one query API for every ecosystem, so the same code correlates the
dependencies the `runtimes` component recovers (Go / Java / .NET / Node) as well
as Python. Offline matching uses a feed keyed by our ecosystem labels.
"""
from __future__ import annotations

import json
import urllib.request

from . import version

# Our ecosystem labels -> the names OSV expects.
OSV_ECOSYSTEM = {
    "PyPI": "PyPI",
    "Go": "Go",
    "npm": "npm",
    "NuGet": "NuGet",
    "Java": "Maven",
    "Maven": "Maven",
}


def _below(ver: str, fixed: str) -> bool:
    return version.less(ver, fixed)


def match_offline(name: str, version: str, ecosystem: str, feed: dict) -> list[dict]:
    recs = (feed.get(ecosystem) or {}).get(name) or []
    return [
        {**r, "ecosystem": ecosystem}
        for r in recs
        if "fixed" not in r or _below(version, r["fixed"])
    ]


def parse_response(obj: dict, ecosystem: str) -> list[dict]:
    out = []
    for v in obj.get("vulns", []) or []:
        out.append(
            {
                "id": v.get("id", "UNKNOWN"),
                "summary": v.get("summary", "") or (v.get("details", "")[:120]),
                "severity": _severity(v),
                "ecosystem": ecosystem,
                "aliases": v.get("aliases", []) or [],
                "references": [
                    {"type": r.get("type", ""), "url": r.get("url", "")}
                    for r in (v.get("references", []) or [])
                ],
            }
        )
    return out


def _severity(vuln: dict) -> str:
    sev = (vuln.get("database_specific") or {}).get("severity")
    if isinstance(sev, str):
        return sev.upper()
    return "UNKNOWN"


def query(name: str, version: str, ecosystem: str, url: str = "https://api.osv.dev/v1/query", timeout: float = 15) -> list[dict]:
    body = json.dumps(
        {"version": version, "package": {"name": name, "ecosystem": OSV_ECOSYSTEM.get(ecosystem, ecosystem)}}
    ).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (fixed host)
        data = json.load(resp)
        if (not isinstance(data, dict) or data.get("next_page_token") or data.get("error")
                or not isinstance(data.get("vulns", []), list)):
            raise ValueError("Incomplete OSV response")
        for item in data.get("vulns", []):
            if not isinstance(item, dict) or not isinstance(item.get("id"), str) or not item["id"].strip():
                raise ValueError("Missing OSV identifier")
        return parse_response({"vulns": [v for v in data.get("vulns", []) if not v.get("withdrawn")]}, ecosystem)
