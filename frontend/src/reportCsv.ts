import { severityWord, type Finding } from "./data.ts";

export function cell(value: unknown) {
  const text = String(value ?? "");
  const safe = /^\s*[=+@-]/.test(text) ? "'" + text : text;
  return '"' + safe.replace(/"/g, '""') + '"';
}

export function findingsCsv(findings: Finding[]): string {
  const header = "cve,component,version,severity,loaded,reachable,epss,kev,risk,fixed";
  const rows = findings.map(f => [
    f.cve, f.distribution, f.version, severityWord(f.severity), f.loaded, f.reachable,
    f.epss, f.kev, f.risk, f.fixed_version,
  ].map(cell).join(","));
  return [header, ...rows].join("\r\n");
}
