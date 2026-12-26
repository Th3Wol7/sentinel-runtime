"""OSV.dev correlation across ecosystems (PyPI, Go, npm, NuGet, Maven, ...).

OSV speaks one query API for every ecosystem, so the same code correlates the
dependencies the `runtimes` component recovers (Go / Java / .NET / Node) as well
as Python. Offline matching uses a feed keyed by our ecosystem labels.
"""
from __future__ import annotations

import json
import urllib.request

# Our ecosystem labels -> the names OSV expects.
OSV_ECOSYSTEM = {
    "PyPI": "PyPI",
    "Go": "Go",
    "npm": "npm",
    "NuGet": "NuGet",
    "Java": "Maven",
    "Maven": "Maven",
}


def _vtuple(v: str) -> tuple[int, ...]:
    # shortcut: numeric dotted compare after stripping a leading 'v' and any
    # pre-release suffix; good across PyPI/Go/npm/NuGet, upgrade to per-ecosystem
    # ordering (semver, Maven) if a feed needs it.
    v = v.lstrip("vV").split("-")[0].split("+")[0]
    out = []
    for piece in v.split("."):
        num = "".join(c for c in piece if c.isdigit())
        out.append(int(num) if num else 0)
    return tuple(out)


def _below(version: str, fixed: str) -> bool:
    return _vtuple(version) < _vtuple(fixed)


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
    # OSV gives a CVSS vector, not a band; take database_specific severity when
    # present, else a conservative default.
    sev = (vuln.get("database_specific") or {}).get("severity")
    if isinstance(sev, str):
        return sev.upper()
    return "HIGH" if vuln.get("severity") else "MEDIUM"


def query(name: str, version: str, ecosystem: str, url: str = "https://api.osv.dev/v1/query", timeout: float = 15) -> list[dict]:
    body = json.dumps(
        {"version": version, "package": {"name": name, "ecosystem": OSV_ECOSYSTEM.get(ecosystem, ecosystem)}}
    ).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (fixed host)
        return parse_response(json.load(resp), ecosystem)
