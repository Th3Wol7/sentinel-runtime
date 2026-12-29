import {
  makeStyles, tokens, shorthands,
  Card, CardHeader, Button, Badge, Text, Subtitle2, Body1, Caption1, Divider, InfoLabel,
} from "@fluentui/react-components";
import {
  ArrowRight16Regular, DocumentArrowUp20Regular, Server20Regular,
  BoxMultiple20Regular, Open16Regular, ScanType20Regular, Cube20Regular,
} from "@fluentui/react-icons";
import { Comparison, unobserved, byPriority, Finding, HostContext, OnAnalysis, Component, urgency, urgencyLevel } from "../data";
import { loadConn } from "../api";
import { FeedStatus } from "./FeedStatus";
import { AnalyzeDialog } from "./AnalyzeDialog";

type View = "overview" | "vulns" | "forensics" | "sbom" | "reach" | "graph" | "containers" | "exploit" | "timeline" | "reports" | "fleet" | "investigate" | "admin" | "help";

const LEVELS: [ "critical" | "severe" | "elevated" | "low", string, string][] = [
  ["critical", "Critical", "var(--sev-critical)"],
  ["severe", "Severe", "var(--sev-high)"],
  ["elevated", "Elevated", "var(--sev-medium)"],
  ["low", "Low", "var(--sev-low)"],
];

const useStyles = makeStyles({
  hero: { marginBottom: tokens.spacingVerticalL },
  tagline: { color: tokens.colorNeutralForeground3, maxWidth: "720px", marginTop: tokens.spacingVerticalXS },
  posture: { marginBottom: tokens.spacingVerticalL },
  postureHead: { display: "flex", alignItems: "baseline", justifyContent: "space-between", gap: tokens.spacingHorizontalM, flexWrap: "wrap" },
  bar: { display: "flex", height: "12px", borderRadius: tokens.borderRadiusSmall, overflow: "hidden", backgroundColor: tokens.colorNeutralBackground3, marginTop: tokens.spacingVerticalM },
  legend: { display: "flex", flexWrap: "wrap", gap: tokens.spacingHorizontalL, marginTop: tokens.spacingVerticalM },
  legendItem: { display: "inline-flex", alignItems: "center", gap: tokens.spacingHorizontalXS },
  swatch: { width: "11px", height: "11px", borderRadius: "2px", flex: "none" },
  cols: { display: "grid", gridTemplateColumns: "minmax(0, 1.1fr) minmax(0, 1fr)", gap: tokens.spacingHorizontalL, alignItems: "start" },
  statRow: { display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(96px, 1fr))", gap: tokens.spacingHorizontalM, marginBottom: tokens.spacingVerticalL },
  stat: { ...shorthands.padding(tokens.spacingVerticalM, tokens.spacingHorizontalM) },
  statNum: { fontSize: "26px", lineHeight: 1, fontWeight: tokens.fontWeightBold, fontVariantNumeric: "slashed-zero tabular-nums" },
  topRow: { display: "flex", alignItems: "center", justifyContent: "space-between", ...shorthands.padding(tokens.spacingVerticalS, "0"), ...shorthands.borderBottom("1px", "solid", tokens.colorNeutralStroke2), cursor: "pointer" },
  intakeCard: { display: "flex", gap: tokens.spacingHorizontalM, alignItems: "flex-start", ...shorthands.padding(tokens.spacingVerticalM, "0"), ...shorthands.borderBottom("1px", "solid", tokens.colorNeutralStroke2) },
  intakeIcon: { color: tokens.colorBrandForeground1, marginTop: "2px" },
  grow: { flex: 1, minWidth: 0 },
  ctxChips: { display: "flex", flexWrap: "wrap", gap: tokens.spacingHorizontalXS, marginTop: tokens.spacingVerticalM },
  cli: { fontFamily: tokens.fontFamilyMonospace, fontSize: tokens.fontSizeBase200, backgroundColor: tokens.colorNeutralBackground3, ...shorthands.padding(tokens.spacingVerticalXS, tokens.spacingHorizontalS), borderRadius: tokens.borderRadiusSmall, display: "block", marginTop: tokens.spacingVerticalXS, whiteSpace: "pre-wrap" },
  dim: { color: tokens.colorNeutralForeground3 },
});

export function Home({ comparison, scope, context, inventory, findings, source, onNavigate, onOpenReport, onLoadSample, onOpenCve, onFindings }: {
  comparison?: Comparison | null; scope?: string;
  context?: HostContext; inventory: Component[]; findings: Finding[]; source: string;
  onNavigate: (v: View) => void; onOpenReport: () => void; onLoadSample: () => void; onOpenCve: (cve: string) => void;
  onFindings: OnAnalysis;
}) {
  const styles = useStyles();
  const conn = loadConn();
  const total = findings.length;
  const packages = inventory.filter(c => c.kind === "distribution");
  const changes = comparison?.components.filter(c => c.status !== "matched").length;
  const called = new Set(findings.flatMap(f => f.observed_calls ?? [])).size;
  const ctx: HostContext = context ?? (findings.find((f) => f.context)?.context || {});
  const top = [...findings].sort(byPriority).slice(0, 5);
  const counts = LEVELS.map(([lvl]) => findings.filter((f) => urgencyLevel(f.risk) === lvl).length);

  return (
    <div>
      <div className={styles.hero}>
        <Body1 block className={styles.tagline}>
          See what your application loaded, check build differences and review calls to affected functions.
        </Body1>
      </div>

      {/* Operational posture — severity distribution across all findings */}
      <Card className={styles.posture}>
        <div className={styles.postureHead}>
          <Subtitle2>Runtime dependencies</Subtitle2>
          <Caption1 className={styles.dim}>{source} · {inventory.length} components · {total} findings</Caption1>
        </div>
        <Body1>Advisory coverage: {scope ?? "unknown"}</Body1>
        <Button style={{ alignSelf: "flex-start" }} onClick={() => onNavigate("sbom")}>
          Inspect runtime SBOM {changes != null && (" / " + changes + " build differences to review")}
        </Button>
        {total === 0 ? (
          <Caption1 className={styles.dim} style={{ display: "block", marginTop: tokens.spacingVerticalM }}>{inventory.length ? "No advisory matches. Check Runtime SBOM for unchecked components." : "Analyze a capture or open a report."}</Caption1>
        ) : (
          <>
            <div className={styles.bar} role="img" aria-label="Severity distribution">
              {LEVELS.map(([lvl, , color], i) => counts[i] > 0 && (
                <div key={lvl} style={{ width: `${(counts[i] / total) * 100}%`, background: color }} title={`${LEVELS[i][1]}: ${counts[i]}`} />
              ))}
            </div>
            <div className={styles.legend}>
              {LEVELS.map(([lvl, label, color], i) => (
                <span key={lvl} className={styles.legendItem}>
                  <span className={styles.swatch} style={{ background: color }} />
                  <Text weight="semibold">{counts[i]}</Text> <Caption1 className={styles.dim}>{label}</Caption1>
                </span>
              ))}
            </div>
          </>
        )}
      </Card>

      <div className={styles.cols}>
        {/* Left: counts + what to fix first */}
        <div>
          <div className={styles.statRow}>
            {([["Packages", packages.length], ["Loaded packages", packages.filter(c => c.loaded).length], ["No activity seen", packages.filter(unobserved).length], ["Dynamic packages", packages.filter(c => c.dynamic_imports?.length).length], ["Affected functions called", called]] as [string, number][]).map(([l, n]) => (
              <Card key={l} className={styles.stat}>
                <Caption1 className={styles.dim}>{l}</Caption1>
                <div className={styles.statNum}>{n}</div>
              </Card>
            ))}
          </div>

          <Card>
            <CardHeader header={<Subtitle2>Deployment priorities</Subtitle2>} description={<Caption1 className={styles.dim}>Observed advisory calls first, then review priority and risk.</Caption1>} />
            <div style={{ marginTop: tokens.spacingVerticalS }}>
              {top.length === 0 && <Caption1 className={styles.dim}>Nothing to triage yet.</Caption1>}
              {top.map((f) => (
                <div key={f.cve} className={styles.topRow} role="button" tabIndex={0}
                     onClick={() => onOpenCve(f.cve)} onKeyDown={(e) => e.key === "Enter" && onOpenCve(f.cve)}>
                  <div>
                    <Text weight="semibold">{f.distribution}</Text> <Caption1 className={styles.dim}>{f.cve}</Caption1>
                    <div><Caption1 className={styles.dim}>{f.priority ?? (f.loaded ? "loaded" : "load unknown")}{f.kev ? " · known exploited" : ""}</Caption1></div>
                  </div>
                  <Badge appearance={(f.risk ?? -1) >= 90 ? "filled" : "outline"} color={(f.risk ?? -1) >= 90 ? "danger" : (f.risk ?? -1) >= 70 ? "important" : (f.risk ?? -1) >= 40 ? "warning" : "informative"}>
                    {urgency(f.risk)} {f.risk}
                  </Badge>
                </div>
              ))}
            </div>
            <Button appearance="subtle" icon={<ArrowRight16Regular />} iconPosition="after" onClick={() => onNavigate("vulns")} style={{ alignSelf: "flex-start", marginTop: tokens.spacingVerticalM }}>
              See all vulnerabilities
            </Button>
          </Card>
        </div>

        {/* Right: runtime context + data intake */}
        <div>
          <Card style={{ marginBottom: tokens.spacingHorizontalL }}>
            <InfoLabel info="Where the analyzed workload runs. Exposure and privilege feed directly into the risk score." size="small">
              <Subtitle2 block>Runtime context</Subtitle2>
            </InfoLabel>
            <div className={styles.ctxChips}>
              {ctx.internet_exposed && <Badge appearance="filled" color="danger">Internet-exposed</Badge>}
              {ctx.root && <Badge appearance="filled" color="important">Runs as root</Badge>}
              {ctx.privileged && <Badge appearance="filled" color="important">Privileged</Badge>}
              {ctx.in_container ? <Badge appearance="tint" color="brand" icon={<Cube20Regular />}>Container: {ctx.container || "yes"}</Badge> : ctx.in_container === false && <Badge appearance="outline">Host workload</Badge>}
              {ctx.pod && <Badge appearance="outline">Pod: {ctx.pod}</Badge>}
              {ctx.host && <Badge appearance="outline">Node: {ctx.host}</Badge>}
              {ctx.criticality && <Badge appearance="outline">Criticality: {ctx.criticality}</Badge>}
              {Object.keys(ctx).length === 0 && <Caption1 className={styles.dim}>No host context in this report.</Caption1>}
            </div>
          </Card>

          <Card>
            <Subtitle2 block>Get data in</Subtitle2>
            <Caption1 className={styles.dim}>Submit a capture and the platform analyzes it, or load an existing report.</Caption1>

            <div className={styles.intakeCard} style={{ marginTop: tokens.spacingVerticalM }}>
              <ScanType20Regular className={styles.intakeIcon} />
              <div className={styles.grow}>
                <Text weight="semibold">Analyze a capture</Text>
                <Body1 block className={styles.dim}>A core dump, Windows minidump, <code>/proc</code> maps, or snapshot. Add the app source for reachability.</Body1>
                <AnalyzeDialog onFindings={onFindings}>
                  <Button size="small" appearance="primary" icon={<ScanType20Regular />} style={{ marginTop: tokens.spacingVerticalS }}>Analyze a capture…</Button>
                </AnalyzeDialog>
                {!conn && <Caption1 className={styles.dim} style={{ display: "block", marginTop: tokens.spacingVerticalXS }}>Requires sign-in on the Fleet screen.</Caption1>}
              </div>
            </div>

            <div className={styles.intakeCard}>
              <DocumentArrowUp20Regular className={styles.intakeIcon} />
              <div className={styles.grow}>
                <Text weight="semibold">Open an analysis report</Text>
                <Body1 block className={styles.dim}>Run a trusted script with its own Python interpreter. Open sentinel-run/report.json here.</Body1>
                <code className={styles.cli}>sentinel run --python .venv/bin/python app.py</code>
                <Button size="small" onClick={onOpenReport} style={{ marginTop: tokens.spacingVerticalS }}>Open report…</Button>
                <Button size="small" appearance="subtle" onClick={onLoadSample} style={{ marginTop: tokens.spacingVerticalS, marginLeft: tokens.spacingHorizontalS }}>Load sample</Button>
              </div>
            </div>

            <div className={styles.intakeCard}>
              <Server20Regular className={styles.intakeIcon} />
              <div className={styles.grow}>
                <Text weight="semibold">Connect live agents</Text>
                <Body1 block className={styles.dim}>Review reports from enrolled agents separately from application captures.</Body1>
                <Button size="small" onClick={() => onNavigate("fleet")} style={{ marginTop: tokens.spacingVerticalS }}>Go to Fleet</Button>
              </div>
            </div>

            <div className={styles.intakeCard} style={{ borderBottom: "none" }}>
              <BoxMultiple20Regular className={styles.intakeIcon} />
              <div className={styles.grow}>
                <Text weight="semibold">Verify a local bundle</Text>
                <Body1 block className={styles.dim}>Replay the capture and compare the CycloneDX export offline.</Body1>
                <code className={styles.cli}>sentinel verify sentinel-run</code>
              </div>
            </div>

            <Divider style={{ margin: `${tokens.spacingVerticalM} 0` }} />
            <FeedStatus />
            <Button appearance="subtle" icon={<Open16Regular />} iconPosition="after" onClick={() => onNavigate("help")} style={{ alignSelf: "flex-start", marginTop: tokens.spacingVerticalS }}>
              Read the user manual
            </Button>
          </Card>
        </div>
      </div>
    </div>
  );
}
