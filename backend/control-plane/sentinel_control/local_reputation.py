"""Opt-in DROP matching. Never send peer addresses to the feed provider."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from http.client import HTTPException
import ipaddress
import json
from threading import Lock
import time
from urllib.request import urlopen


def fetch(version, now):
    url = f"https://www.spamhaus.org/drop/drop_v{version}.json"
    with urlopen(url, timeout=8) as response:
        raw = response.read(2_000_001)
    if not raw or len(raw) > 2_000_000:
        raise ValueError
    *rows, meta = [json.loads(line) for line in raw.splitlines() if line.strip()]
    stamp = meta["timestamp"]
    if (meta["type"] != "metadata" or not rows or meta["records"] != len(rows)
            or not isinstance(meta["copyright"], str) or type(stamp) is not int or not -300 <= now - stamp <= 7 * 86400):
        raise ValueError
    index = {}
    for row in rows:
        network = ipaddress.ip_network(row["cidr"])
        if network.version != version or not network.prefixlen or not isinstance(row["sblid"], str):
            raise ValueError
        index.setdefault(int(network.netmask), {})[int(network.network_address)] = (
            f"{network} · {row['sblid']}")
    return index, dict(url=url, published=datetime.fromtimestamp(stamp, timezone.utc).isoformat(),
                       records=len(rows), sha256=hashlib.sha256(raw).hexdigest(), copyright=meta["copyright"])


class Reputation:
    def __init__(self):
        self.lock = Lock()
        self.index = {}
        self.sources = []
        self.retry = 0

    def apply(self, snapshot):
        with self.lock:
            now = time.time()
            if now >= self.retry:
                self.retry = now + 3600
                try:
                    v4, v6 = (fetch(v, now) for v in (4, 6))
                    self.index = {4: v4[0], 6: v6[0]}
                    self.sources = [v4[1], v6[1]]
                except (ValueError, TypeError, OSError, HTTPException, KeyError, RecursionError):
                    self.sources = []
                    self.index = {}
            snapshot["sources"] = self.sources
            for row in snapshot["rows"]:
                for peer in row["peers"]:
                    if not peer["public"]:
                        continue
                    ip = ipaddress.ip_address(peer["ip"])
                    for mask, prefixes in self.index.get(ip.version, {}).items():
                        match = prefixes.get(int(ip) & mask)
                        if match:
                            peer["listed"] = match
                            break
