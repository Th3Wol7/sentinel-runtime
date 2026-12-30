import { readFileSync } from "node:fs";
import { readAnalysis } from "./src/api.ts";
import { summarizeHar } from "./src/har.ts";
import { findingsCsv } from "./src/reportCsv.ts";
import { executiveText, technicalRows } from "./src/reportExports.ts";

const input = JSON.parse(readFileSync(0, "utf8"));
const view = process.argv[2];
function inspect() {
  if (view === "har") return summarizeHar(input);
  const report = readAnalysis(input);
  switch (view) {
    case "report": return report;
    case "graph": return report.graph ?? null;
    case "findings": return report.findings;
    case "csv": return findingsCsv(report.findings);
    case "technical": return technicalRows(report);
    case "executive": return executiveText(report, "Imported report");
    default: throw new Error("Unknown view");
  }
}

process.stdout.write(JSON.stringify(inspect()));
