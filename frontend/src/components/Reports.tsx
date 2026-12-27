import { useState } from "react";
import {
  makeStyles, tokens, shorthands,
  Card, TabList, Tab, Button, Text, Title3, Subtitle2, Body1, Caption1, Badge,
} from "@fluentui/react-components";
import { ArrowDownload16Regular } from "@fluentui/react-icons";
import { Finding, urgency, reachLabel, severityWord } from "../data";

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

function executiveText(f: Finding[], source: string): string {
  const loaded = f.filter((x) => x.loaded).length;
  const reach = f.filter((x) => x.reachable === true).length;
  const act = f.filter((x) => x.risk >= 70);
  const kev = f.filter((x) => x.kev).length;
  const lines = [
    `Sentinel Runtime - Executive Summary`,
    `Source: ${source}`,
    ``,
    `${f.length} vulnerabilities were found across the service's recovered dependencies. ` +
    `${loaded} are in components actually loaded into memory, and ${reach} have vulnerable code reachable from the service's entry points. ` +
    `${kev} are known to be exploited in the wild.`,
    ``,
    `${act.length} require prompt attention (runtime risk 70+):`,
    ...act.map((x) => `  • ${x.distribution} ${x.version} - ${x.cve} - ${urgency(x.risk)} (${x.risk})${x.fixed_version ? `, fix: upgrade to ${x.fixed_version}` : ""}`),
    ``,
    `Recommendation: prioritise the items above; the remainder are lower risk because the vulnerable code is not loaded or not reachable.`,
  ];
  return lines.join("\n");
}

function technicalRows(f: Finding[]): string {
  const header = "cve,component,version,severity,loaded,reachable,epss,kev,risk,fixed";
  const rows = f.map((x) =>
    [x.cve, x.distribution, x.version, severityWord(x.severity), x.loaded, x.reachable, x.epss ?? "", x.kev ?? false, x.risk, x.fixed_version ?? ""].join(","));
  return [header, ...rows].join("\n");
}

export function Reports({ findings, source }: { findings: Finding[]; source: string }) {
  const styles = useStyles();
  const [tab, setTab] = useState("executive");
  const act = findings.filter((x) => x.risk >= 70);
  const loaded = findings.filter((x) => x.loaded).length;
  const reach = findings.filter((x) => x.reachable === true).length;

  return (
    <Card>
      <div className={styles.head}>
        <div>
          <Title3 block>Reports</Title3>
          <Caption1 className={styles.dim}>Generated from the current analysis · {source}</Caption1>
        </div>
        <div style={{ display: "flex", gap: tokens.spacingHorizontalS }}>
          <Button icon={<ArrowDownload16Regular />} onClick={() => download("executive-summary.txt", executiveText(findings, source), "text/plain")}>Executive (TXT)</Button>
          <Button icon={<ArrowDownload16Regular />} onClick={() => download("findings.csv", technicalRows(findings), "text/csv")}>Technical (CSV)</Button>
          <Button icon={<ArrowDownload16Regular />} onClick={() => download("findings.json", JSON.stringify(findings, null, 2), "application/json")}>Raw (JSON)</Button>
        </div>
      </div>

      <TabList selectedValue={tab} onTabSelect={(_, d) => setTab(d.value as string)} style={{ marginTop: tokens.spacingVerticalL }}>
        <Tab value="executive">Executive</Tab>
        <Tab value="technical">Technical</Tab>
      </TabList>

      {tab === "executive" ? (
        <div className={styles.body}>
          <Body1 block className={styles.para}>
            <strong>{findings.length}</strong> vulnerabilities were found; <strong>{loaded}</strong> are loaded into memory and <strong>{reach}</strong> are reachable.
            The {act.length} items below carry a Severe or Critical runtime risk and should be addressed first.
          </Body1>
          <Subtitle2 block>Priority items</Subtitle2>
          {act.length === 0 ? <Body1 className={styles.dim}>Nothing at Severe or Critical runtime risk.</Body1> :
            act.map((x) => (
              <div key={x.cve} className={styles.line}>
                <span><Text weight="semibold">{x.distribution}</Text> <Caption1 className={styles.dim}>{x.cve}</Caption1>{x.fixed_version ? <Caption1 className={styles.dim}> · upgrade to {x.fixed_version}</Caption1> : ""}</span>
                <Badge appearance={x.risk >= 90 ? "filled" : "outline"} color={x.risk >= 90 ? "danger" : "important"}>{urgency(x.risk)} {x.risk}</Badge>
              </div>
            ))}
        </div>
      ) : (
        <div className={styles.body}>
          <Subtitle2 block>All findings</Subtitle2>
          {findings.map((x) => (
            <div key={x.cve + x.distribution} className={styles.line}>
              <span><Text weight="semibold">{x.distribution} {x.version}</Text> <Caption1 className={styles.dim}>{x.cve} · {severityWord(x.severity)} · {reachLabel(x)}</Caption1></span>
              <Caption1 className={styles.dim}>risk {x.risk}</Caption1>
            </div>
          ))}
        </div>
      )}
    </Card>
  );
}
