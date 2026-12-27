import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from sentinel_vulnintel import advisories, cache, correlate, epss, kev, osv, poc, version


def test_poc_source_parse_and_filter():
    assert poc.parse({"CVE-1": ["repo"], "CVE-2": []}) == {"CVE-1"}
    assert poc.parse([{"cve": "CVE-9"}, {"nope": 1}]) == {"CVE-9"}


def test_cache_reuses_until_ttl(tmp_path):
    calls = {"n": 0}

    def fetchit():
        calls["n"] += 1
        return ["CVE-1"]

    path = str(tmp_path / "c.json")
    assert cache.get_or_fetch(path, "kev", 100, fetchit) == ["CVE-1"]
    assert cache.get_or_fetch(path, "kev", 100, fetchit) == ["CVE-1"]
    assert calls["n"] == 1  # second call served from cache
    # a key written with ttl<=0 is always stale -> each read refetches
    cache.get_or_fetch(path, "expired", -1, fetchit)
    cache.get_or_fetch(path, "expired", -1, fetchit)
    assert calls["n"] == 3


def test_version_ordering_handles_multidigit_and_prereleases():
    assert version.less("1.9.0", "1.10.0")        # multi-digit, not string compare
    assert version.less("1.0.0-rc1", "1.0.0")     # pre-release below release
    assert not version.less("1.0.0", "1.0.0-rc1")
    assert version.less("v1.2", "1.2.1")          # leading v + padding
    assert not version.less("2.0.0", "2.0.0")

FEED = {
    "Go": {"github.com/pkg/errors": [{"id": "GO-2023-1", "fixed": "0.9.2", "severity": "HIGH"}]},
    "npm": {"lodash": [{"id": "CVE-2021-23337", "fixed": "4.17.21", "severity": "HIGH"}]},
    "NuGet": {"Newtonsoft.Json": [{"id": "CVE-2024-21907", "fixed": "13.0.1", "severity": "MEDIUM"}]},
    "PyPI": {"pyyaml": [{"id": "CVE-2020-14343", "fixed": "5.4", "severity": "CRITICAL"}]},
}


def test_offline_matches_each_ecosystem():
    assert osv.match_offline("github.com/pkg/errors", "0.9.1", "Go", FEED)
    assert not osv.match_offline("github.com/pkg/errors", "0.9.2", "Go", FEED)  # at fix
    assert osv.match_offline("lodash", "4.17.20", "npm", FEED)
    assert osv.match_offline("Newtonsoft.Json", "12.0.3", "NuGet", FEED)


def test_osv_response_parsing():
    resp = {"vulns": [{"id": "CVE-X", "summary": "bad", "database_specific": {"severity": "critical"}}]}
    rows = osv.parse_response(resp, "Go")
    assert rows == [
        {"id": "CVE-X", "summary": "bad", "severity": "CRITICAL", "ecosystem": "Go", "aliases": [], "references": []}
    ]


def test_epss_and_kev_parsing():
    assert epss.parse({"data": [{"cve": "CVE-1", "epss": "0.42"}, {"cve": "CVE-2", "epss": "0.01"}]}) == {
        "CVE-1": 0.42,
        "CVE-2": 0.01,
    }
    assert kev.parse({"vulnerabilities": [{"cveID": "CVE-2021-23337"}, {"cveID": "CVE-9"}]}) == {
        "CVE-2021-23337",
        "CVE-9",
    }


def test_enrich_multi_ecosystem_with_epss_and_kev():
    comps = [
        {"name": "lodash", "version": "4.17.20", "ecosystem": "npm"},
        {"name": "github.com/pkg/errors", "version": "0.9.1", "ecosystem": "Go"},
    ]
    rows = correlate.enrich(
        comps, feed=FEED, epss={"CVE-2021-23337": 0.9, "GO-2023-1": 0.1}, kev={"CVE-2021-23337"}
    )
    by_cve = {r["cve"]: r for r in rows}
    assert by_cve["CVE-2021-23337"]["kev"] is True and by_cve["CVE-2021-23337"]["epss"] == 0.9
    assert by_cve["GO-2023-1"]["ecosystem"] == "Go"
    assert rows[0]["cve"] == "CVE-2021-23337"  # KEV + high EPSS sorts first


def test_advisories_poc_and_maturity():
    vuln = {
        "references": [
            {"type": "ADVISORY", "url": "https://vendor.example/advisory/123"},
            {"type": "FIX", "url": "https://github.com/org/repo/commit/abc"},
            {"type": "WEB", "url": "https://www.exploit-db.com/exploits/50000"},
        ]
    }
    assert advisories.advisory_links(vuln) == ["https://vendor.example/advisory/123"]
    assert advisories.has_public_poc(vuln)                 # exploit-db link
    assert advisories.maturity(vuln) == "poc"
    assert advisories.maturity(vuln, kev=True) == "active"  # KEV outranks PoC
    assert advisories.maturity({"references": []}) == "theoretical"


def test_advisory_feeds_recognised_by_source_host():
    # OSV leaves distro/vendor advisories as plain WEB refs — classify by host.
    vuln = {
        "references": [
            {"type": "WEB", "url": "https://access.redhat.com/security/cve/CVE-1"},
            {"type": "WEB", "url": "https://github.com/org/repo/security/advisories/GHSA-xxxx"},
            {"type": "WEB", "url": "https://example.com/blog/post"},  # not an advisory
        ]
    }
    assert advisories.advisory_links(vuln) == [
        "https://access.redhat.com/security/cve/CVE-1",
        "https://github.com/org/repo/security/advisories/GHSA-xxxx",
    ]
    assert advisories.advisory_sources(vuln) == [
        {"url": "https://access.redhat.com/security/cve/CVE-1", "source": "Red Hat"},
        {"url": "https://github.com/org/repo/security/advisories/GHSA-xxxx", "source": "GitHub"},
    ]


def test_osv_parse_carries_references_and_aliases():
    resp = {"vulns": [{"id": "CVE-X", "aliases": ["GHSA-aaa"], "references": [{"type": "ADVISORY", "url": "u"}]}]}
    row = osv.parse_response(resp, "npm")[0]
    assert row["aliases"] == ["GHSA-aaa"] and row["references"][0]["url"] == "u"


def test_enrich_attaches_maturity_and_sorts_active_first():
    # Online path: inject two OSV-shaped vulns via a mock server would be heavy;
    # exercise enrich with an offline feed carrying references instead.
    feed = {
        "npm": {
            "lodash": [
                {"id": "CVE-LOW", "fixed": "9", "references": []},
                {"id": "CVE-POC", "fixed": "9", "references": [{"type": "EXPLOIT", "url": "x"}]},
            ]
        }
    }
    rows = correlate.enrich([{"name": "lodash", "version": "1.0.0", "ecosystem": "npm"}], feed=feed, kev={"CVE-LOW"})
    assert rows[0]["cve"] == "CVE-LOW" and rows[0]["maturity"] == "active"  # KEV first
    poc_row = next(r for r in rows if r["cve"] == "CVE-POC")
    assert poc_row["poc"] is True and poc_row["maturity"] == "poc"


# --- live fetch against mock servers ---
def _server(handler_body):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            length = int(self.headers.get("Content-Length", 0))
            if length:
                self.rfile.read(length)
            body = json.dumps(handler_body(self.path)).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_POST = do_GET

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    h, p = httpd.server_address
    return httpd, f"http://{h}:{p}"


def test_epss_fetch_live():
    httpd, base = _server(lambda path: {"data": [{"cve": "CVE-1", "epss": "0.73"}]})
    try:
        assert epss.fetch(["CVE-1"], url=base) == {"CVE-1": 0.73}
    finally:
        httpd.shutdown()


def test_kev_fetch_live():
    httpd, base = _server(lambda path: {"vulnerabilities": [{"cveID": "CVE-2021-23337"}]})
    try:
        assert kev.fetch(url=base) == {"CVE-2021-23337"}
    finally:
        httpd.shutdown()


def test_osv_query_live():
    httpd, base = _server(lambda path: {"vulns": [{"id": "CVE-9", "summary": "x"}]})
    try:
        rows = osv.query("lodash", "4.0.0", "npm", url=base)
        assert rows[0]["id"] == "CVE-9" and rows[0]["ecosystem"] == "npm"
    finally:
        httpd.shutdown()


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__]))
