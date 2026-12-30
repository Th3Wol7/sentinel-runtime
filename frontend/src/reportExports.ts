import { type Analysis, type Finding, preDeploy, inventoryRows, urgency } from "./data.ts";
import { cell } from "./reportCsv.ts";

export function observationScope({ recovered, metadata }: Analysis): string {
  const coverage = recovered && "execution_coverage" in recovered && recovered.execution_coverage;
  const scope = coverage && typeof coverage === "object" && "scope" in coverage && typeof coverage.scope === "string"
    ? coverage.scope : "unknown";
  const receipt = metadata && "collector_receipt" in metadata && metadata.collector_receipt;
  const relay = receipt && typeof receipt === "object" && "agent" in receipt && typeof receipt.agent === "string"
    && "binding" in receipt && typeof receipt.binding === "string"
    ? `Receipt from ${receipt.agent} (${receipt.binding}). Verify by replay before relying on an imported receipt.`
    : "No collector receipt.";
  return `Execution coverage: ${scope}. Missing calls cannot rule out execution. ${relay}`;
}

export function executiveText(analysis: Analysis, source: string): string {
  const { findings: f, inventory, metadata } = analysis;
  const loaded = f.filter((x) => x.loaded).length;
  const reach = f.filter((x) => x.reachable === true).length;
  const act = f.filter(preDeploy);
  const kev = f.filter((x) => x.kev).length;
  const lines = [
    `Sentinel Runtime - Executive Summary`,
    `Source: ${source}`,
    `Advisory coverage: ${metadata?.feed_scope ?? "unknown"}`,
    observationScope(analysis),
    ``,
    inventory.length ? `${inventory.length} components, ${inventory.filter(x => x.loaded).length} loaded, ${inventory.filter(x => x.correlation === "unchecked").length} unchecked.`
      : "No runtime inventory supplied.",
    `${f.length} advisory matches, ${loaded} in loaded components, ${reach} with reachability evidence.`,
    `${kev} have a supplied known-exploitation flag.`,
    ``,
    `${act.length} require attention before deployment:`,
    ...act.map((x) => `  • ${x.distribution} ${x.version} - ${x.cve} - ${urgency(x.risk)} (${x.risk}) ${x.priority ?? ""} ${x.observed_calls?.join(", ") ?? ""}${x.fixed_version ? `, fix: upgrade to ${x.fixed_version}` : ""}`),
    ``,
    "No match does not establish safety. Check version and feed coverage.",
    "",
    "Runtime inventory",
    ...inventory.map(c => `  ${c.name} ${c.version ?? "unknown"} · ${c.kind} · ${c.correlation}`),
  ];
  return lines.join("\n");
}

export function technicalRows(analysis: Analysis): string {
  const header = "component,version,kind,ref,installed,loaded,executed,correlation,cve,severity,reachable,epss,kev,risk,fixed,priority,reason,observed_calls,attribution,dynamic_imports,build_status,build_versions,ecosystem,unchecked_reason,instance_id,acquired_at";
  const rows = [header];
  const changes = new Map(analysis.comparison?.components.map(c => [c.component_ref, c]));
  function append(component: unknown[], f?: Finding, evidence: unknown[] = []) {
    rows.push([...component, f?.cve, f?.severity, f?.reachable, f?.epss, f?.kev, f?.risk, f?.fixed_version, f?.priority, f?.priority_reason, f?.observed_calls?.join(" "), ...evidence, analysis.metadata?.target?.instance_id, analysis.metadata?.timestamp].map(cell).join(","));
  }
  for (const c of inventoryRows(analysis)) {
    const fields = [c.name, c.version, c.kind, c.ref, c.installed, c.loaded, c.executed, c.correlation];
    const change = changes.get(c.ref);
    const evidence = [c.attribution, c.dynamic_imports?.join(" "), change?.status, change?.build_versions.join(" "), c.ecosystem, c.unchecked_reason];
    if (!c.vulns.length) append(fields, undefined, evidence);
    for (const f of c.vulns) append(fields, f, evidence);
  }
  for (const change of analysis.comparison?.components ?? []) {
    if (change.status === "build_only") append([change.name, "", "build_only", "", "", "", "", ""],
      undefined, ["", "", change.status, change.build_versions.join(" "), "PyPI", ""]);
  }
  if (!analysis.inventory.length) {
    for (const f of analysis.findings) append([f.distribution, f.version, "", "", "", f.loaded, f.executed, ""], f, ["", "", "", "", "", ""]);
  }
  return rows.join("\r\n");
}
