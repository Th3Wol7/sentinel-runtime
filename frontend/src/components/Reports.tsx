import { executiveText, observationScope, technicalRows } from "../reportExports";
import { findingsCsv } from "../reportCsv";
import { useState } from "react";
import {
  makeStyles, tokens, shorthands,
  Card, TabList, Tab, Button, Text, Subtitle2, Body1, Caption1, Badge,
} from "@fluentui/react-components";
import { ArrowDownload16Regular } from "@fluentui/react-icons";
import { Analysis, preDeploy, urgency, reachLabel, severityWord } from "../data";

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
