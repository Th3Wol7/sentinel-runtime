import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from sentinel_vulnintel import correlate, epss, kev, osv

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
    assert rows == [{"id": "CVE-X", "summary": "bad", "severity": "CRITICAL", "ecosystem": "Go"}]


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
