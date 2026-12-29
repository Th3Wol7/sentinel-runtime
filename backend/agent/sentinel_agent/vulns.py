"""CVE correlation + runtime risk scoring.

Offline by default: matches recovered distributions against a bundled vuln feed
(see data/vulns.sample.json). Pass online=True to query OSV.dev instead. The
runtime risk score is the whole point of this project: a CVE on a NOT_LOADED
package scores far lower than the same CVE on a LOADED, internet-facing one.
"""
from __future__ import annotations

import json
import urllib.request
from pathlib import Path

_SEVERITY_BASE = {"CRITICAL": 40, "HIGH": 30, "MEDIUM": 15, "LOW": 5}


def _version_tuple(v: str) -> tuple[int, ...]:
    # shortcut: numeric dotted versions only (1.2.3); upgrade to `packaging`
    # if the feed ever needs epochs, pre-releases or local versions.
    parts = []
    for piece in v.split("."):
        num = "".join(c for c in piece if c.isdigit())
        parts.append(int(num) if num else 0)
    return tuple(parts)


def _version_in_range(version: str, upper_exclusive: str) -> bool:
    if not all(x.isascii() and x.isdigit() for value in (version, upper_exclusive) for x in value.split(".")):
        return False
    left, right = _version_tuple(version), _version_tuple(upper_exclusive)
    width = max(len(left), len(right))
    return left + (0,) * (width - len(left)) < right + (0,) * (width - len(right))


def load_feed(path: str | Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _normalize(name: str) -> str:
    # PEP 503 name normalization, so installed "PyYAML" matches feed "pyyaml".
    return name.lower().replace("_", "-").replace(".", "-")


def match_offline(distribution: str, version: str, feed: dict) -> list[dict]:
    """Return vuln records from the offline feed affecting this version."""
    table = feed.get("PyPI", {})
    recs = table.get(distribution)
    if recs is None:
        nd = _normalize(distribution)
        recs = next((v for k, v in table.items() if _normalize(k) == nd), [])
    return [rec for rec in recs if _version_in_range(version, rec["fixed"])]


def match_online(distribution: str, version: str) -> list[dict]:
    """Query OSV.dev for a single package@version. Network required."""
    body = json.dumps(
        {"version": version, "package": {"name": distribution, "ecosystem": "PyPI"}}
    ).encode()
    req = urllib.request.Request(
        "https://api.osv.dev/v1/query", data=body, headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310 (fixed host)
        data = json.load(resp)
    out = []
    for vuln in data.get("vulns", []):
        if vuln.get("withdrawn"):
            continue
        if not vuln.get("id"):
            raise ValueError("Missing OSV advisory identifier")
        out.append(
            {
                "id": vuln["id"], "aliases": sorted(vuln.get("aliases", [])),
                "fixed": "",
                "severity": _osv_severity(vuln),
                "epss": None,
                "kev": None,
            }
        )
    return out


def _osv_severity(vuln: dict) -> str:
    label = str((vuln.get("database_specific") or {}).get("severity", "")).upper()
    return {"MODERATE": "MEDIUM", "IMPORTANT": "HIGH"}.get(label, label if label in _SEVERITY_BASE else "UNKNOWN")


def breakdown(severity, loaded, epss, kev, reachable=None, context=None):
    context = context or {}
    if epss is not None and not 0 <= epss <= 1:
        raise ValueError("EPSS outside [0,1]")
    points = {
        "severity": _SEVERITY_BASE.get(severity.upper(), 10),
        "loaded": 30 if loaded is True else 0,
        "epss": (epss or 0) * 20,
        "kev": 10 if kev is True else 0,
        "path": 15 if reachable is True else -5 if reachable is False else 0,
        "exposure": 15 if context.get("internet_exposed") is True else 0,
        "privilege": 10 if context.get("root") is True or context.get("privileged") is True else 0,
        "criticality": {"critical": 20, "high": 10, "low": -10}.get(context.get("criticality"), 0),
    }
    total = round(sum(points.values()), 1)
    return {"points": points, "subtotal": total, "score": min(max(total, 0), 100)}


def risk_score(severity, loaded, epss, kev, reachable=None, context=None):
    return breakdown(severity, loaded, epss, kev, reachable, context)["score"]


def correlate(classified: list[dict], feed: dict | None, online: bool = False) -> list[dict]:
    """Attach vulns + runtime risk to each classified distribution."""
    enriched = []
    for item in classified:
        loaded = item["status"] == "LOADED"
        if online:
            vulns = match_online(item["distribution"], item["version"])
        else:
            vulns = match_offline(item["distribution"], item["version"], feed or {})
        scored = [
            {
                **v,
                "risk": risk_score(v.get("severity", "MEDIUM"), loaded, v.get("epss", 0.0), v.get("kev", False)),
            }
            for v in vulns
        ]
        enriched.append(
            {**item, "vulnerabilities": scored, "max_risk": max((v["risk"] for v in scored), default=0.0)}
        )
    enriched.sort(key=lambda x: x["max_risk"], reverse=True)
    return enriched
