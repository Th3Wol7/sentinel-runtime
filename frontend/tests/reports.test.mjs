import assert from "node:assert/strict";
import test from "node:test";
import { summarizeHar } from "../src/har.ts";
import { readAnalysis } from "../src/api.ts";
import { SAMPLE, SAMPLE_INVENTORY, urgency } from "../src/data.ts";
import { findingsCsv } from "../src/reportCsv.ts";
import { registrationGroups, isRegistration } from "../src/registrations.ts";

test("Windows grouping keeps source evidence, versions and publishers distinct", () => {
  const app = { name: "Editor", publisher: "Studio", version: "2", source: "Appx", key: "main", kind: "Application", running: [] };
  const rows = [
    app, { ...app, name: "editor ", key: "bundle", kind: "Bundle" },
    { ...app, key: "old", version: "1" }, { ...app, key: "other", publisher: "Other" },
    { ...app, key: "lang", kind: "Resource" }, { ...app, key: "lib", kind: "Framework" },
  ];
  const grouped = registrationGroups(rows, false, false, "bundle");
  assert.equal(grouped.hidden, 2);
  assert.equal(grouped.total, 3);
  assert.deepEqual(grouped.visible.map(g => g.records), [rows.slice(0, 2)]);
  assert.equal(registrationGroups(rows, false, true, "lang").visible[0].records.length, 4);
  const raw = registrationGroups(rows, true, false, "");
  assert.deepEqual(raw.visible.flatMap(g => g.records), rows);
  assert.equal(raw.hidden, 0);
  assert.equal(raw.visible[1].productId, grouped.visible[0].productId);
  assert.notEqual(raw.visible[2].productId, raw.visible[0].productId);
});

test("Windows registration validation requires process evidence for Running", () => {
  const app = { name: "App", publisher: "", version: "1", source: "Appx", key: "app", kind: "Application" };
  const process = { pid: 5, executable: "app.exe", started: "2026-01-01T00:00:00Z", method: "Appx install directory" };
  assert.ok(isRegistration({ ...app, running: [process] }));
  assert.equal(isRegistration({ ...app, running: [{ pid: 5 }] }), false);
  assert.equal(isRegistration({ ...app, running: [{ ...process, pid: 0 }] }), false);
});

test("runtime graph anchors evidence in the same capture and component", () => {
  const artifact = "1".repeat(64);
  const component = SAMPLE_INVENTORY[0];
  const edge = { source: "a", target: "b", type: "INSTALLED", observed: true,
    confidence: 90, artifact, evidence_source: "/inventory/0" };
  const report = { inventory: [component], findings: [], metadata: { evidence_hash: artifact, engine_version: "2.4" },
    graph: { nodes: [{ id: "a", label: "Application", name: "example" },
      { id: "b", label: "Package", name: component.name, component_ref: component.ref }], edges: [edge] } };
  assert.deepEqual(readAnalysis(report).graph, report.graph);
  for (const change of [{ artifact: "2".repeat(64) }, { target: "a" }, { target: "missing" },
    { evidence_source: "/inventory/0/__proto__" }, { evidence_source: "/inventory/1" }]) {
    assert.throws(() => readAnalysis({ ...report, graph: { ...report.graph, edges: [{ ...edge, ...change }] } }));
  }
});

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


test("a relay edge requires its own receipt for this capture", () => {
  const artifact = "a".repeat(64);
  const receipt = { artifact, agent: "host", binding: "self-reported target", mac: "b".repeat(64) };
  const graph = { nodes: [{ id: "a", label: "Collector", name: "host" }, { id: "b", label: "Process", name: "orders" }],
    edges: [{ source: "a", target: "b", type: "RELAYED_CAPTURE", evidence_source: "/metadata/collector_receipt",
      observed: true, artifact, binding: receipt.binding, confidence: 90 }] };
  const metadata = { engine_version: "2.4", evidence_hash: artifact, collector_receipt: receipt };
  const report = { metadata, inventory: [], findings: [], graph };
  assert.deepEqual(readAnalysis(report).graph, graph);
  for (const change of [{ agent: "other" }, { artifact: "0".repeat(64) }, { binding: "different" }]) {
    assert.throws(() => readAnalysis({ ...report, metadata: { ...metadata, collector_receipt: { ...receipt, ...change } } }));
  }
});

test("HAR summary excludes credentials, paths, values and raw field names", () => {
  const request = {
    method: "POST", url: "https://PRIVATE@example.org/PRIVATE?token=PRIVATE",
    headers: [{ name: "Authorization", value: "PRIVATE" }], bodySize: 73,
    postData: { mimeType: "application/json", text: JSON.stringify({ children: [{ PRIVATE_email: "PRIVATE" }] }) },
  };
  const summary = summarizeHar({ log: { entries: [{ request, response: { status: 202 } }, null] } });
  assert.equal(summary.skipped, 1);
  assert.equal(JSON.stringify(summary).includes("PRIVATE"), false);
  assert.deepEqual(summary.rows[0], { origin: "https://example.org", method: "POST", body: "JSON",
    size: 73, received: true, flags: ["URL · credential", "Query · credential", "Header · credential", "JSON · personal identifier"] });
});

test("HAR missing data stays unknown and non-HTTP records are excluded", () => {
  const request = { method: "GET", url: "http://example.org", bodySize: -1 };
  const summary = summarizeHar({ log: { entries: [{ request }, { request: { ...request, url: "file:///example" } }] } });
  assert.equal(summary.skipped, 1);
  assert.equal(summary.rows[0].size, null);
  assert.equal(summary.rows[0].received, false);
  assert.equal(summary.rows[0].body, "Body unavailable");
  assert.throws(() => summarizeHar({ log: { entries: Array(10001) } }));
});

import { readReview } from "../src/review.ts";

test("scan results preserve unavailable network coverage and reject malformed evidence", () => {
  const result = { state: "Stopped", samples: 1, network: 0, checked: 0, skipped: 2,
    public: 0, matches: 0, at: "now", containers: [], warnings: [], rows: [], sources: [] };
  assert.equal(readReview(result).state, "Stopped");
  assert.throws(() => readReview({ ...result, network: null }));
  assert.throws(() => readReview({ ...result, rows: [{ pid: 1 }] }));
  assert.throws(() => readReview({ state: "Finished" }));
});
