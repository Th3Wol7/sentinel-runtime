"""Render a Report to Markdown / HTML / PDF, and findings to CSV."""
from __future__ import annotations

import csv
import html
import io
import textwrap

from . import pdf
from .build import Report, Table, reach_word, urgency


def to_markdown(report: Report) -> str:
    out = [f"# {report.title}", "", f"_Generated {report.generated}_", ""]
    out += [f"- {s}" for s in report.summary]
    if report.narrative:
        out += ["", report.narrative]
    for t in report.tables:
        out += ["", f"## {t.heading}", "", "| " + " | ".join(t.columns) + " |", "|" + "|".join(["---"] * len(t.columns)) + "|"]
        out += ["| " + " | ".join(r) + " |" for r in t.rows]
    return "\n".join(out) + "\n"


def to_html(report: Report) -> str:
    e = html.escape
    parts = [
        "<!doctype html><meta charset='utf-8'>",
        f"<title>{e(report.title)}</title>",
        "<body style=\"font-family:Segoe UI,Arial,sans-serif;max-width:900px;margin:2rem auto\">",
        f"<h1>{e(report.title)}</h1><p><em>Generated {e(report.generated)}</em></p>",
        "<ul>" + "".join(f"<li>{e(s)}</li>" for s in report.summary) + "</ul>",
    ]
    if report.narrative:
        parts.append(f"<p>{e(report.narrative)}</p>")
    for t in report.tables:
        parts.append(f"<h2>{e(t.heading)}</h2><table border=1 cellpadding=6 cellspacing=0>")
        parts.append("<tr>" + "".join(f"<th>{e(c)}</th>" for c in t.columns) + "</tr>")
        for r in t.rows:
            parts.append("<tr>" + "".join(f"<td>{e(str(c))}</td>" for c in r) + "</tr>")
        parts.append("</table>")
    parts.append("</body>")
    return "\n".join(parts)


def to_pdf(report: Report) -> bytes:
    lines = [report.title, report.generated, ""]
    lines += [f"  - {s}" for s in report.summary]
    if report.narrative:
        lines += ["", *textwrap.wrap(report.narrative, 95)]
    for t in report.tables:
        lines += ["", t.heading, "-" * len(t.heading)]
        widths = [max([len(c)] + [len(str(r[i])) for r in t.rows]) for i, c in enumerate(t.columns)]
        lines.append("  ".join(c.ljust(widths[i]) for i, c in enumerate(t.columns)))
        for r in t.rows:
            lines.append("  ".join(str(r[i]).ljust(widths[i]) for i in range(len(t.columns))))
    return pdf.render(lines)


def inventory_to_csv(table: Table) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(table.columns)
    for row in table.rows:
        writer.writerow("'" + s if s.lstrip().startswith(("=", "+", "-", "@")) else s for s in row)
    return buf.getvalue()


def findings_to_csv(findings: list[dict]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["component", "version", "advisory", "severity", "loaded", "reachable", "risk", "functions"])
    for f in findings:
        w.writerow(
            [
                f.get("distribution", ""),
                f.get("version", ""),
                f.get("cve", ""),
                urgency(f.get("risk", 0)),
                bool(f.get("loaded")),
                reach_word(f),
                f.get("risk", 0),
                ";".join(f.get("functions") or []),
            ]
        )
    return buf.getvalue()
