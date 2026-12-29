import assert from "node:assert/strict";
import test from "node:test";
import { readAnalysis } from "../src/api.ts";
import { SAMPLE, SAMPLE_INVENTORY, urgency } from "../src/data.ts";
import { findingsCsv } from "../src/reportCsv.ts";

test("legacy arrays and envelopes keep unknowns separate from negative observations", () => {
  const rows = [{ cve: "CVE-1", distribution: "widget", version: "1" }, { cve: "CVE-2" }];
  for (const input of [rows, { findings: rows }]) {
    const report = readAnalysis(input);
    assert.deepEqual(report.inventory, []);
    const [first, second] = report.findings;
    assert.deepEqual(first.functions, []);
    assert.equal(first.loaded, null);
    assert.equal(first.reachable, null);
    assert.equal(urgency(second.risk), "Unscored");
    assert.deepEqual(readAnalysis(JSON.parse(JSON.stringify(report))).findings, report.findings);
  }
});

test("legacy CSV keeps its column order and escapes spreadsheet input", () => {
  const rows = [{ cve: "CVE-1", distribution: '=a,"x"', version: "1", severity: "HIGH",
    loaded: true, reachable: false, epss: 0, kev: false, risk: 70, fixed_version: "2" }];
  const csv = findingsCsv(readAnalysis(rows).findings);
  assert.equal(csv, 'cve,component,version,severity,loaded,reachable,epss,kev,risk,fixed\r\n' +
    `"CVE-1","'=a,""x""","1","High","true","false","0","false","70","2"`);
});

test("full reports retain inventory and findings-only JSON remains readable", () => {
  const current = readAnalysis({ findings: SAMPLE, inventory: SAMPLE_INVENTORY });
  assert.deepEqual(current.inventory, SAMPLE_INVENTORY);
  assert.deepEqual(readAnalysis(JSON.parse(JSON.stringify(current.findings))).findings, SAMPLE);
});

test("malformed fields, broken references and wrong saved report IDs fail validation", () => {
  for (const row of [{}, { cve: "" }, { cve: "A", functions: "load" }, { cve: "A", risk: "99" },
    { cve: "A", loaded: "false" }, { cve: "A", observed_calls: [{}] }]) {
    assert.throws(() => readAnalysis([row]));
  }
  assert.throws(() => readAnalysis({ inventory: SAMPLE_INVENTORY, findings: [{ ...SAMPLE[0], component_ref: "missing" }] }));
  assert.throws(() => readAnalysis({ id: "other", findings: [] }, "mine"));
  assert.throws(() => readAnalysis({ inventory: [], findings: [{ cve: "A" }] }));
});
