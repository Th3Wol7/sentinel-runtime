import csv
import io

from sentinel_report import build, render

FINDINGS = [
    {"distribution": "pyyaml", "version": "5.3", "cve": "CVE-2020-14343", "loaded": True,
     "functions": ["yaml.load"], "reachable": True, "evidence": ["app", "yaml.load"], "risk": 100},
    {"distribution": "jinja2", "version": "3.0.0", "cve": "CVE-2024-22195", "loaded": True,
     "functions": ["jinja2.Template"], "reachable": False, "evidence": None, "risk": 40},
    {"distribution": "requests", "version": "2.25.0", "cve": "CVE-2023-32681", "loaded": False,
     "functions": [], "reachable": None, "evidence": None, "risk": 35},
]
EVENTS = [
    {"ts": 1700000000, "kind": "privilege_escalation", "host": "n1", "subject": "10:nginx", "detail": "euid 1000 -> 0"},
    {"ts": 1700000050, "kind": "user_login", "host": "control-plane", "subject": "root", "detail": "role=admin"},
]


def test_executive_summary_counts():
    rep = build.executive(FINDINGS)
    joined = " ".join(rep.summary)
    assert "Vulnerabilities detected: 3" in joined
    assert "Reachable in running code: 1" in joined
    assert "Critical severity: 1" in joined
    assert rep.tables[0].rows[0][0] == "pyyaml 5.3"  # highest risk first


def test_csv_export_round_trips():
    text = render.findings_to_csv(FINDINGS)
    rows = list(csv.DictReader(io.StringIO(text)))
    assert len(rows) == 3
    assert rows[0]["component"] == "pyyaml" and rows[0]["reachable"] == "yes"
    assert rows[2]["reachable"] == "n/a"  # unassessed
    assert rows[0]["functions"] == "yaml.load"


def test_markdown_contains_key_data():
    md = render.to_markdown(build.technical(FINDINGS))
    assert "CVE-2020-14343" in md and "| pyyaml |" in md and md.startswith("# ")


def test_pdf_is_valid_and_text_is_searchable():
    data = render.to_pdf(build.technical(FINDINGS))
    assert data.startswith(b"%PDF-") and data.rstrip().endswith(b"%%EOF")
    assert b"/Type /Catalog" in data
    assert b"pyyaml" in data and b"CVE-2020-14343" in data  # uncompressed, searchable

    # Every xref offset must point at its object (what a reader relies on).
    xref_off = int(data.rsplit(b"startxref", 1)[1].split(b"%%EOF")[0].strip())
    assert data[xref_off : xref_off + 4] == b"xref"
    lines = data[xref_off:].split(b"\n")
    count = int(lines[1].split()[1])
    for i in range(1, count):
        off = int(lines[2 + i].split()[0])
        assert data[off : off + len(f"{i} 0 obj")] == f"{i} 0 obj".encode()


def test_incident_report_includes_timeline():
    rep = build.incident(FINDINGS, EVENTS)
    headings = [t.heading for t in rep.tables]
    assert headings[0] == "Timeline" and "Findings" in headings
    assert rep.tables[0].rows[0][1] == "privilege_escalation"  # earliest event first


def test_full_report_without_matches(tmp_path):
    import json
    from sentinel_report.cli import main

    path = tmp_path / "report.json"
    path.write_text(json.dumps({"findings": [], "inventory": [
        dict(name="demo", version="1", kind="distribution", loaded=True, executed=None,
             installed=True, ref="demo", correlation="no_match")]}))
    for fmt in ("csv", "md", "html", "pdf"):
        out = tmp_path / ("inventory." + fmt)
        assert main(["-i", str(path), "--format", fmt, "-o", str(out)]) == 0
        assert b"demo" in out.read_bytes() and b"no_match" in out.read_bytes()
