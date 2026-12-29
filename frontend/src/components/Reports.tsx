import { cell, findingsCsv } from "../reportCsv";
import { useState } from "react";
import {
  makeStyles, tokens, shorthands,
  Card, TabList, Tab, Button, Text, Subtitle2, Body1, Caption1, Badge,
} from "@fluentui/react-components";
import { ArrowDownload16Regular } from "@fluentui/react-icons";
import { Analysis, preDeploy, inventoryRows, Finding, urgency, reachLabel, severityWord } from "../data";

const useStyles = makeStyles({
  head: { display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: tokens.spacingHorizontalM },
  body: { marginTop: tokens.spacingVerticalL },
  line: { display: "flex", justifyContent: "space-between", ...shorthands.padding(tokens.spacingVerticalS, "0"), ...shorthands.borderBottom("1px", "solid", tokens.colorNeutralStroke2) },
  dim: { color: tokens.colorNeutralForeground3 },
  para: { marginBottom: tokens.spacingVerticalM },
});

function download(name: string, text: string, mime: string) {
  const url = URL.createObjectURL(new Blob([text], { type: mime }));
  const a = document.createElement("a"); a.href = url; a.download = name; a.click(); URL.revokeObjectURL(url);
}

function observationScope({ recovered, metadata }: Analysis): string {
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

function executiveText(analysis: Analysis, source: string): string {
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

function technicalRows(analysis: Analysis): string {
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

export function Reports({ analysis, source }: { analysis: Analysis; source: string }) {
  const { findings, inventory } = analysis;
  const styles = useStyles();
  const [tab, setTab] = useState("executive");
  const act = findings.filter(preDeploy);
  const loaded = inventory.filter((x) => x.loaded).length;
  const reach = findings.filter((x) => x.reachable === true).length;

  return (
    <Card>
      <div className={styles.head}>
        <Caption1 className={styles.dim}>Generated from the current analysis · {source}</Caption1>
        <div style={{ display: "flex", flexWrap: "wrap", gap: tokens.spacingHorizontalS }}>
          <Button icon={<ArrowDownload16Regular />} onClick={() => download("executive-summary.txt", executiveText(analysis, source), "text/plain")}>Executive (TXT)</Button>
          <Button icon={<ArrowDownload16Regular />} onClick={() => download("runtime.csv", technicalRows(analysis), "text/csv")}>Technical (CSV)</Button>
          <Button icon={<ArrowDownload16Regular />} onClick={() => download("runtime.json", JSON.stringify(analysis, null, 2), "application/json")}>Raw (JSON)</Button>
          <Button onClick={() => download("findings.csv", findingsCsv(findings), "text/csv")}>Findings only (CSV)</Button>
          <Button onClick={() => download("findings.json", JSON.stringify(findings, null, 2), "application/json")}>Findings only (JSON)</Button>
        </div>
      </div>

      <Caption1>Advisory coverage: {analysis.metadata?.feed_scope ?? "unknown"}</Caption1>
      <Caption1>{observationScope(analysis)}</Caption1>
      <TabList selectedValue={tab} onTabSelect={(_, d) => setTab(d.value as string)} style={{ marginTop: tokens.spacingVerticalL }}>
        <Tab value="executive">Executive</Tab>
        <Tab value="technical">Technical</Tab>
      </TabList>

      {tab === "executive" ? (
        <div className={styles.body}>
          <Body1 block className={styles.para}>
            {inventory.length ? <><strong>{inventory.length}</strong> components · <strong>{loaded}</strong> loaded · </> : "No runtime inventory supplied. "}
            <strong>{findings.length}</strong> advisory matches · <strong>{reach}</strong> with reachability evidence.
            The {act.length} items below need review or a fix before deployment.
          </Body1>
          <Subtitle2 block>Priority items</Subtitle2>
          {act.length === 0 ? <Body1 className={styles.dim}>No pre-deployment priorities identified with this coverage.</Body1> :
            act.map((x) => (
              <div key={x.cve} className={styles.line}>
                <span><Text weight="semibold">{x.distribution}</Text> <Caption1 className={styles.dim}>{x.cve} {x.priority}</Caption1>{x.fixed_version ? <Caption1 className={styles.dim}> · upgrade to {x.fixed_version}</Caption1> : ""}</span>
                <Badge appearance={(x.risk ?? -1) >= 90 ? "filled" : "outline"} color={(x.risk ?? -1) >= 90 ? "danger" : "important"}>{urgency(x.risk)} {x.risk}</Badge>
              </div>
            ))}
        </div>
      ) : (
        <div className={styles.body}>
          <Subtitle2 block>Runtime inventory</Subtitle2>
          {inventory.map(c => (
            <div key={c.ref} className={styles.line}>
              <Text>{c.name} {c.version}</Text>
              <Caption1>{c.kind.replace("_", " ")} · {c.correlation.replace("_", " ")}</Caption1>
            </div>
          ))}
          <Subtitle2 block>All findings</Subtitle2>
          {findings.map((x) => (
            <div key={x.cve + x.distribution} className={styles.line}>
              <span><Text weight="semibold">{x.distribution} {x.version}</Text> <Caption1 className={styles.dim}>{x.cve} · {severityWord(x.severity)} · {reachLabel(x)}</Caption1></span>
              <Caption1 className={styles.dim}>risk {x.risk ?? "unknown"}</Caption1>
            </div>
          ))}
        </div>
      )}
    </Card>
  );
}
