"""Assemble report structures from orchestrator findings (+ timeline events)."""
from __future__ import annotations

import time
from dataclasses import dataclass


@dataclass
class Table:
    heading: str
    columns: list[str]
    rows: list[list[str]]


@dataclass
class Report:
    title: str
    generated: str
    summary: list[str]
    narrative: str
    tables: list[Table]


def urgency(risk: float) -> str:
    if risk >= 90:
        return "Critical"
    if risk >= 70:
        return "Severe"
    if risk >= 40:
        return "Elevated"
    return "Low"


def reach_word(f: dict) -> str:
    return {True: "yes", False: "no", None: "n/a"}[f.get("reachable")]


def _now() -> str:
    return time.strftime("%Y-%m-%d %H:%M")


def _stats(findings: list[dict]) -> tuple[int, int, int, int]:
    loaded = sum(1 for f in findings if f.get("loaded"))
    reachable = sum(1 for f in findings if f.get("reachable") is True)
    critical = sum(1 for f in findings if f.get("risk", 0) >= 90)
    return len(findings), loaded, reachable, critical


def _summary(findings: list[dict]) -> list[str]:
    total, loaded, reachable, critical = _stats(findings)
    return [
        f"Vulnerabilities detected: {total}",
        f"Active in memory: {loaded}",
        f"Reachable in running code: {reachable}",
        f"Critical severity: {critical}",
    ]


def inventory_table(items, findings):
    advisories = {item["ref"]: [] for item in items}
    for finding in findings:
        advisories[finding["component_ref"]].append(finding["cve"])
    rows = [[c["name"], c["version"] or "", c["kind"],
             "executed" if c["executed"] else "loaded" if c["loaded"] else "installed" if c["installed"] else "unknown",
             c["correlation"], ", ".join(advisories[c["ref"]])] for c in items]
    return Table("Runtime inventory", ["component", "version", "kind", "state", "correlation", "advisories"], rows)


def executive(findings: list[dict]) -> Report:
    total, loaded, reachable, critical = _stats(findings)
    top = sorted(findings, key=lambda f: f.get("risk", 0), reverse=True)[:5]
    rows = [
        [f"{f['distribution']} {f['version']}", f["cve"], urgency(f.get("risk", 0)), reach_word(f), str(f.get("risk", 0))]
        for f in top
    ]
    narrative = (
        f"Of {total} advisory matches, {loaded} have load evidence and {reachable} have reachability evidence. "
        f"{critical} are critical. Missing evidence does not establish safety."
    )
    return Report(
        "Runtime Supply-Chain Report - Executive Summary",
        _now(),
        _summary(findings),
        narrative,
        [Table("Top exposures", ["Component", "Advisory", "Severity", "Reachable", "Risk"], rows)],
    )


def technical(findings: list[dict]) -> Report:
    rows = [
        [
            f["distribution"],
            f["version"],
            f["cve"],
            urgency(f.get("risk", 0)),
            reach_word(f),
            str(f.get("risk", 0)),
            ", ".join(f.get("functions") or []),
        ]
        for f in sorted(findings, key=lambda f: f.get("risk", 0), reverse=True)
    ]
    return Report(
        "Runtime Supply-Chain Report - Technical Detail",
        _now(),
        _summary(findings),
        "",
        [Table("Findings", ["Component", "Version", "Advisory", "Severity", "Reachable", "Risk", "Affected code"], rows)],
    )


def incident(findings: list[dict], events: list[dict]) -> Report:
    ev_rows = [
        [
            time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e.get("ts", 0))),
            e.get("kind", ""),
            e.get("host", ""),
            e.get("subject", ""),
            e.get("detail", ""),
        ]
        for e in sorted(events, key=lambda e: e.get("ts", 0))
    ]
    tech = technical(findings)
    narrative = (
        f"This incident view correlates {len(events)} observed events with {len(findings)} vulnerability "
        f"findings. Review privilege escalations and injected modules against the reachable exposures below."
    )
    return Report(
        "Runtime Supply-Chain Report - Incident",
        _now(),
        _summary(findings),
        narrative,
        [Table("Timeline", ["Time", "Event", "Host", "Subject", "Detail"], ev_rows), *tech.tables],
    )
