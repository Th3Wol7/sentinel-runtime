"""Enrich OSV matches once. Replays use only the recorded responses."""
import re

from sentinel_vulnintel import advisories, epss, kev


def _cves(record):
    return sorted({key for key in [record["id"], *record.get("aliases", [])]
                   if isinstance(key, str) and re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", key)})


def enrich(matches):
    records = [r for group in matches.values() for r in group]
    ids = sorted({key for r in records for key in _cves(r)})
    scores, catalog = {}, None
    for start in range(0, len(ids), 50):
        try:
            scores.update(epss.fetch(ids[start:start + 50]))
        except (OSError, ValueError, TypeError, AttributeError):
            continue
    if ids:
        try:
            catalog = kev.fetch() or None
        except (OSError, ValueError, TypeError, AttributeError):
            pass
    for record in records:
        keys = _cves(record)
        values = {k: scores[k] for k in keys if type(scores.get(k)) in (int, float) and 0 <= scores[k] <= 1}
        listed = [k for k in keys if catalog and k in catalog]
        record.update(epss_by_cve=values, kev_ids=listed)
        if keys:
            record["epss"] = max(values.values(), default=None)
            record["kev"] = bool(listed) if catalog is not None else None


def details(record, online):
    info = {"source": "OSV" if online else "offline rules", "advisories": advisories.advisory_links(record),
            "public_poc_reference": advisories.has_public_poc(record)}
    if online:
        info.update(epss_by_cve=record.get("epss_by_cve", {}), kev_ids=record.get("kev_ids", []))
    return info
