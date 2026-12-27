import {
  makeStyles, tokens, shorthands,
  Card, CardHeader, Text, Title2, Title3, Caption1, Badge, ProgressBar, Button, InfoLabel, Divider,
} from "@fluentui/react-components";
import { ArrowRight16Regular } from "@fluentui/react-icons";
import { Finding, urgency, urgencyLevel, reachLabel } from "../data";

const useStyles = makeStyles({
  grid: { display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(170px, 1fr))", gap: tokens.spacingHorizontalL, marginBottom: tokens.spacingVerticalXL },
  stat: { ...shorthands.padding(tokens.spacingVerticalL, tokens.spacingHorizontalL) },
  statNum: { fontSize: "34px", lineHeight: "1", fontWeight: tokens.fontWeightBold, fontVariantNumeric: "slashed-zero tabular-nums" },
  statLabel: { color: tokens.colorNeutralForeground3, marginTop: tokens.spacingVerticalXS },
  cols: { display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(300px, 1fr))", gap: tokens.spacingHorizontalL },
  topRow: { display: "flex", alignItems: "center", justifyContent: "space-between", ...shorthands.padding(tokens.spacingVerticalS, "0"), ...shorthands.borderBottom("1px", "solid", tokens.colorNeutralStroke2), cursor: "pointer" },
  bar: { display: "flex", alignItems: "center", gap: tokens.spacingHorizontalM, marginBottom: tokens.spacingVerticalS },
  barLabel: { width: "72px", flexShrink: 0 },
  barCount: { width: "28px", textAlign: "right", fontVariantNumeric: "slashed-zero tabular-nums" },
});

export function Overview({ findings, source, onOpenCve, onGoVulns }: {
  findings: Finding[]; source: string; onOpenCve: (cve: string) => void; onGoVulns: () => void;
}) {
  const styles = useStyles();
  const loaded = findings.filter((f) => f.loaded).length;
  const reachable = findings.filter((f) => f.reachable === true).length;
  const kev = findings.filter((f) => f.kev).length;
  const actNow = findings.filter((f) => f.risk >= 70).length;

  const levels = ["critical", "severe", "elevated", "low"] as const;
  const counts = levels.map((l) => findings.filter((f) => urgencyLevel(f.risk) === l).length);
  const max = Math.max(1, ...counts);
  const top = [...findings].sort((a, b) => b.risk - a.risk).slice(0, 5);

  const stats: [string, number, string][] = [
    ["Findings", findings.length, "Vulnerabilities across every recovered component."],
    ["Loaded", loaded, "Vulnerable components actually resident in memory — real attack surface."],
    ["Reachable", reachable, "Vulnerable code with a path from an entry point."],
    ["Known exploited", kev, "On CISA's Known Exploited Vulnerabilities list."],
    ["Act now", actNow, "Severe or Critical runtime risk (70+)."],
  ];

  return (
    <div>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline", marginBottom: tokens.spacingVerticalL }}>
        <Title2>Security posture</Title2>
        <Caption1 style={{ color: tokens.colorNeutralForeground3 }}>Source: {source}</Caption1>
      </div>

      <div className={styles.grid}>
        {stats.map(([label, n, info]) => (
          <Card key={label} className={styles.stat}>
            <InfoLabel info={info} size="small"><Caption1 className={styles.statLabel}>{label}</Caption1></InfoLabel>
            <div className={styles.statNum}>{n}</div>
          </Card>
        ))}
      </div>

      <div className={styles.cols}>
        <Card>
          <CardHeader header={<Title3>Highest runtime risk</Title3>} description={<Caption1>Fix these first — ranked by exploitability now, not raw severity.</Caption1>} />
          <div>
            {top.map((f) => (
              <div key={f.cve} className={styles.topRow} onClick={() => onOpenCve(f.cve)} role="button" tabIndex={0}
                   onKeyDown={(e) => (e.key === "Enter") && onOpenCve(f.cve)}>
                <div>
                  <Text weight="semibold">{f.distribution}</Text> <Caption1 style={{ color: tokens.colorNeutralForeground3 }}>{f.cve}</Caption1>
                  <div><Caption1>{reachLabel(f)}{f.kev ? " · known exploited" : ""}</Caption1></div>
                </div>
                <Badge appearance={f.risk >= 90 ? "filled" : "outline"} color={f.risk >= 90 ? "danger" : f.risk >= 70 ? "important" : f.risk >= 40 ? "warning" : "informative"}>
                  {urgency(f.risk)} {f.risk}
                </Badge>
              </div>
            ))}
          </div>
          <Button appearance="subtle" icon={<ArrowRight16Regular />} iconPosition="after" onClick={onGoVulns} style={{ marginTop: tokens.spacingVerticalM, alignSelf: "flex-start" }}>
            See all vulnerabilities
          </Button>
        </Card>

        <Card>
          <CardHeader header={<Title3>By urgency</Title3>} description={<Caption1>How the findings distribute across urgency bands.</Caption1>} />
          <div style={{ marginTop: tokens.spacingVerticalM }}>
            {levels.map((l, i) => (
              <div key={l} className={styles.bar}>
                <Caption1 className={styles.barLabel} style={{ textTransform: "capitalize" }}>{l}</Caption1>
                <div style={{ flex: 1 }}><ProgressBar value={counts[i] / max} thickness="large"
                  color={l === "critical" || l === "severe" ? "error" : l === "elevated" ? "warning" : "success"} /></div>
                <Caption1 className={styles.barCount}>{counts[i]}</Caption1>
              </div>
            ))}
          </div>
          <Divider style={{ margin: `${tokens.spacingVerticalL} 0` }} />
          <Caption1 style={{ color: tokens.colorNeutralForeground3 }}>
            Of {findings.length} findings, {loaded} are loaded and {reachable} are reachable — the rest are lower priority because the vulnerable code is not in play.
          </Caption1>
        </Card>
      </div>
    </div>
  );
}
