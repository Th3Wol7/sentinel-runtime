"""User-initiated desktop product review against the public NVD catalog."""
from __future__ import annotations

import json
import re
from urllib.parse import urlencode
from urllib.request import urlopen


def page(endpoint, params, field):
    url = "https://services.nvd.nist.gov/rest/json/" + endpoint + "/2.0?"
    with urlopen(url + urlencode({**params, "resultsPerPage": 100}), timeout=15) as response:
        data = json.loads(response.read(8 * 1024 * 1024))
    rows, total = data[field], data["totalResults"]
    if not isinstance(rows, list) or type(total) is not int or len(rows) != min(total, 100):
        raise ValueError
    return rows, total > len(rows)


def application(value):
    return isinstance(value, str) and len(value) <= 512 and re.fullmatch(
        r"cpe:2\.3:a:[\w.+-]+:[\w.+-]+:[\w.+-]+:[*-](?::[\w.*+-]+){6}", value, re.ASCII)


def catalog(name, version):
    if not (isinstance(name, str) and 0 < len(name) <= 128 and name.strip()
            and isinstance(version, str) and re.fullmatch(r"[\w.+-]{1,128}", version, re.ASCII)):
        raise ValueError
    rows, partial = page("cpes", {"keywordSearch": name + " " + version}, "products")
    candidates = set()
    for row in rows:
        entry = row["cpe"]
        value = entry["cpeName"]
        if entry["deprecated"] is False and application(value):
            product, release = value.split(":")[4:6]
            words = re.findall("[a-z0-9]+", product.lower())
            if release == version and words and set(words) <= set(re.findall("[a-z0-9]+", name.lower())):
                candidates.add(value)
    return dict(items=sorted(candidates), partial=partial)


def vulnerabilities(cpe):
    if not application(cpe):
        raise ValueError
    rows, partial = page("cves", {"cpeName": cpe, "isVulnerable": "", "noRejected": ""}, "vulnerabilities")
    ids = [row["cve"]["id"] for row in rows]
    if not all(re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", value) for value in ids):
        raise ValueError
    return dict(items=ids, partial=partial)
