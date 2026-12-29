"""CVE correlation + runtime risk scoring.

Offline by default: matches recovered distributions against a bundled vuln feed
(see data/vulns.sample.json). Pass online=True to query OSV.dev instead. The
runtime risk score is the whole point of this project: a CVE on a NOT_LOADED
package scores far lower than the same CVE on a LOADED, internet-facing one.
"""
from __future__ import annotations

import json
import re
import urllib.request
from pathlib import Path

try:
    from packaging.version import InvalidVersion, Version
except ImportError:
    Version = None

_SEVERITY_BASE = {"CRITICAL": 40, "HIGH": 30, "MEDIUM": 15, "LOW": 5}


def version_key(raw):
    """Use PEP 440 when available. Standalone collectors accept numeric releases."""
    if not isinstance(raw, str) or not raw.strip() or "+" in raw:
        return None
    if Version is None:
        if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", raw):
            return None
        release = list(map(int, raw.split(".")))
        while len(release) > 1 and release[-1] == 0:
            release.pop()
        return tuple(release)
    try:
        return Version(raw)
    except InvalidVersion:
        return None


def load_feed(path: str | Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def assess_offline(distribution: str, version: str, feed: dict):
    current = version_key(version)
    if current is None:
        return [], "missing version" if not version else "vendor or unsupported version"
    key = normalize(distribution)
    rules = [rule for name, records in feed.get("PyPI", {}).items()
             if normalize(name) == key for rule in records]
    if not rules:
        return [], "no package rules"
    matches = {}
    for rule in rules:
        if not isinstance(rule, dict) or not rule.get("id"):
            raise ValueError("Invalid package advisory")
        fixed = version_key(rule.get("fixed"))
        introduced = version_key(rule["introduced"]) if "introduced" in rule else None
        if fixed is None or ("introduced" in rule and (introduced is None or introduced >= fixed)):
            raise ValueError("Invalid advisory range")
        if current < fixed and (introduced is None or current >= introduced):
            if matches.setdefault(rule["id"], rule) != rule:
                raise ValueError("Conflicting package advisory")
    return list(matches.values()), None


def match_offline(distribution: str, version: str, feed: dict) -> list[dict]:
    return assess_offline(distribution, version, feed)[0]


def match_online(distribution: str, version: str) -> list[dict]:
    """Query OSV.dev for a single package@version. Network required."""
    body = json.dumps(
        {"version": version, "package": {"name": distribution, "ecosystem": "PyPI"}}
    ).encode()
    req = urllib.request.Request(
        "https://api.osv.dev/v1/query", data=body, headers={"Content-Type": "application/json"}
    )
    pages = set()
    rows = []
    while True:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.load(resp)
        if not isinstance(data, dict) or "error" in data or not isinstance(data.get("vulns", []), list):
            raise ValueError("Invalid OSV response")
        rows.extend(data.get("vulns", []))
        token = data.get("next_page_token")
        if not token:
            break
        if not isinstance(token, str) or token in pages or len(pages) >= 100:
            raise ValueError("Incomplete OSV pagination")
        pages.add(token)
        req.data = json.dumps(dict(json.loads(body), page_token=token)).encode()
    out = []
    for vuln in rows:
        if vuln.get("withdrawn"):
            continue
        if not vuln.get("id"):
            raise ValueError("Missing OSV advisory identifier")
        out.append(
            {
                "id": vuln["id"], "aliases": sorted(vuln.get("aliases", [])),
                "references": [{"url": r["url"], "type": r.get("type", "WEB")}
                               for r in vuln.get("references", []) if isinstance(r, dict)
                               and isinstance(r.get("url"), str) and r["url"].startswith(("https://", "http://"))],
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
        reason = None
        if online:
            if version_key(item["version"]) is None:
                vulns, reason = [], "missing or unsupported version"
            else:
                vulns = match_online(item["distribution"], item["version"])
        else:
            vulns, reason = assess_offline(item["distribution"], item["version"], feed or {})
        scored = [
            {
                **v,
                "risk": risk_score(v.get("severity", "MEDIUM"), loaded, v.get("epss", 0.0), v.get("kev", False)),
            }
            for v in vulns
        ]
        enriched.append(
            {**item, "unchecked_reason": reason, "vulnerabilities": scored, "max_risk": max((v["risk"] for v in scored), default=0.0)}
        )
    enriched.sort(key=lambda x: x["max_risk"], reverse=True)
    return enriched
