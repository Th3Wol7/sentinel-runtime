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
    return _version_tuple(version) < _version_tuple(upper_exclusive)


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
        out.append(
            {
                "id": vuln.get("id", "UNKNOWN"),
                "fixed": "",
                "severity": _osv_severity(vuln),
                "epss": 0.0,
                "kev": False,
            }
        )
    return out


def _osv_severity(vuln: dict) -> str:
    for s in vuln.get("severity", []):
        score = s.get("score", "")
        if score.startswith("CVSS"):
            return "HIGH"  # shortcut: OSV gives a CVSS vector, not a band; upgrade to parse it
    return "MEDIUM"


def risk_score(
    severity: str,
    loaded: bool,
    epss: float,
    kev: bool,
    reachable: bool | None = None,
    context: dict | None = None,
) -> float:
    """Runtime Risk Score (0-100). Loaded + KEV + high EPSS dominate CVSS alone.

    `reachable` is the reachability-engine verdict for the vulnerable function:
    True boosts, False (analyzed, no static path) strongly deprioritizes — this
    is the false positive the platform exists to kill. None = not analyzed.

    `context` is the host situation (from `hostcontext`): an internet-exposed,
    root, or privileged-container process is a far more attractive target.
    """
    score = _SEVERITY_BASE.get(severity.upper(), 10)
    if loaded:
        score += 30
    score += epss * 20
    if kev:
        score += 10
    if reachable is True:
        score += 15
    elif reachable is False:
        score -= 25
    if context:
        if context.get("internet_exposed"):
            score += 15
        if context.get("root"):
            score += 10
        if context.get("privileged"):
            score += 10
        # Business criticality of the affected asset.
        score += {"critical": 20, "high": 10, "normal": 0, "low": -10}.get(context.get("criticality"), 0)
    return min(max(round(score, 1), 0.0), 100.0)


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
