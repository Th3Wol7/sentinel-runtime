import { useRef, useState } from "react";
import {
  makeStyles, tokens, shorthands,
  Card, CardHeader, Button, Badge, Spinner, Text, Title1, Title3, Subtitle2, Body1, Caption1, Divider, InfoLabel, MessageBar, MessageBarBody,
} from "@fluentui/react-components";
import {
  Memory16Regular, BoxMultiple20Regular, Flowchart20Regular, Share20Regular,
  Cube20Regular, Target20Regular, ArrowRight16Regular, DocumentArrowUp20Regular,
  Server20Regular, Clock20Regular, Open16Regular, ScanType20Regular,
} from "@fluentui/react-icons";
import { Finding, HostContext, urgency } from "../data";
import { analyzeCapture, loadConn } from "../api";
import { FeedStatus } from "./FeedStatus";

const useStyles = makeStyles({
  hero: { marginBottom: tokens.spacingVerticalXL },
  tagline: { color: tokens.colorNeutralForeground2, maxWidth: "720px", marginTop: tokens.spacingVerticalS },
  pillars: { display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(240px, 1fr))", gap: tokens.spacingHorizontalM, marginBottom: tokens.spacingVerticalXXL },
  pillar: { ...shorthands.padding(tokens.spacingVerticalL), cursor: "pointer", height: "100%" },
  pillarTop: { display: "flex", alignItems: "center", gap: tokens.spacingHorizontalS, marginBottom: tokens.spacingVerticalS },
  pillarIcon: { color: tokens.colorBrandForeground1, display: "flex" },
  pillarStat: { marginTop: tokens.spacingVerticalM, display: "flex", alignItems: "center", gap: tokens.spacingHorizontalXS },
  cols: { display: "grid", gridTemplateColumns: "minmax(0, 1.1fr) minmax(0, 1fr)", gap: tokens.spacingHorizontalL, alignItems: "start" },
  statRow: { display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(110px, 1fr))", gap: tokens.spacingHorizontalM, marginBottom: tokens.spacingVerticalL },
  stat: { ...shorthands.padding(tokens.spacingVerticalM, tokens.spacingHorizontalM) },
  statNum: { fontSize: "28px", lineHeight: 1, fontWeight: tokens.fontWeightBold, fontVariantNumeric: "slashed-zero tabular-nums" },
  topRow: { display: "flex", alignItems: "center", justifyContent: "space-between", ...shorthands.padding(tokens.spacingVerticalS, "0"), ...shorthands.borderBottom("1px", "solid", tokens.colorNeutralStroke2), cursor: "pointer" },
  intakeCard: { display: "flex", gap: tokens.spacingHorizontalM, alignItems: "flex-start", ...shorthands.padding(tokens.spacingVerticalM, "0"), ...shorthands.borderBottom("1px", "solid", tokens.colorNeutralStroke2) },
  intakeIcon: { color: tokens.colorBrandForeground1, marginTop: "2px" },
  grow: { flex: 1, minWidth: 0 },
  ctxChips: { display: "flex", flexWrap: "wrap", gap: tokens.spacingHorizontalXS, marginTop: tokens.spacingVerticalM },
  cli: { fontFamily: tokens.fontFamilyMonospace, fontSize: tokens.fontSizeBase200, backgroundColor: tokens.colorNeutralBackground3, ...shorthands.padding(tokens.spacingVerticalXS, tokens.spacingHorizontalS), borderRadius: tokens.borderRadiusSmall, display: "block", marginTop: tokens.spacingVerticalXS, whiteSpace: "pre-wrap" },
  dim: { color: tokens.colorNeutralForeground3 },
  feed: { display: "flex", alignItems: "center", gap: tokens.spacingHorizontalXS },
});

type View = "vulns" | "graph" | "timeline" | "fleet" | "investigate" | "help";

export function Home({ findings, source, onNavigate, onOpenReport, onLoadSample, onOpenCve, onFindings }: {
  findings: Finding[]; source: string;
  onNavigate: (v: View) => void; onOpenReport: () => void; onLoadSample: () => void; onOpenCve: (cve: string) => void;
  onFindings: (f: Finding[], source: string) => void;
}) {
  const styles = useStyles();
  const conn = loadConn();
  const captureRef = useRef<HTMLInputElement>(null);
  const [analyzing, setAnalyzing] = useState(false);
  const [note, setNote] = useState<{ intent: "error" | "success"; text: string } | null>(null);

  async function onCapture(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = ""; // allow re-selecting the same file
    if (!file) return;
    if (!conn) { setNote({ intent: "error", text: "Sign in on the Fleet screen to analyze a capture on the server." }); return; }
    setAnalyzing(true); setNote(null);
    try {
      const r = await analyzeCapture(conn, file);
      const f = r.findings as Finding[];
      onFindings(f, file.name);
      setNote({ intent: "success", text: `Analyzed ${file.name} (${r.mode}) — recovered the runtime SBOM and found ${f.length} known-vulnerable loaded ${f.length === 1 ? "package" : "packages"}.` });
    } catch (err) { setNote({ intent: "error", text: (err as Error).message }); }
    finally { setAnalyzing(false); }
  }
  const total = findings.length;
  const loaded = findings.filter((f) => f.loaded).length;
  const reachable = findings.filter((f) => f.reachable === true).length;
  const kev = findings.filter((f) => f.kev).length;
  const actNow = findings.filter((f) => f.risk >= 70).length;
  const ctx: HostContext = findings.find((f) => f.context)?.context || {};
  const top = [...findings].sort((a, b) => b.risk - a.risk).slice(0, 5);

  const pillars: { icon: JSX.Element; name: string; desc: string; stat: string; go: View }[] = [
    { icon: <Memory16Regular />, name: "Memory Forensics", desc: "Recover what a process has actually loaded — from live /proc, ELF cores, and Windows minidumps.", stat: `${loaded} loaded of ${total}`, go: "vulns" },
    { icon: <BoxMultiple20Regular />, name: "Runtime SBOM", desc: "The real bill of materials: components resident in memory, not just what's installed on disk.", stat: `${total} components`, go: "vulns" },
    { icon: <Flowchart20Regular />, name: "Reachability", desc: "Whether the vulnerable code is actually reachable from an entry point — static paths plus runtime traces.", stat: `${reachable} reachable`, go: "vulns" },
    { icon: <Share20Regular />, name: "Attack Graphs", desc: "Trace the path from the application through each component and vulnerability to the affected code.", stat: "Explore the graph", go: "graph" },
    { icon: <Cube20Regular />, name: "Container Awareness", desc: "Resolve the workload's container and pod, and factor host exposure into the risk.", stat: ctx.in_container ? (ctx.container || "containerized") : "host workload", go: "vulns" },
    { icon: <Target20Regular />, name: "Exploit Prediction", desc: "EPSS likelihood and CISA KEV so you fix what's weaponized now, not just what scores high.", stat: `${kev} known-exploited`, go: "vulns" },
  ];

  return (
    <div>
      <div className={styles.hero}>
        <Title1>Runtime incident-response platform</Title1>
        <Body1 block className={styles.tagline}>
          Memory forensics, a runtime SBOM, reachability analysis, attack graphs, container awareness, and exploit
          prediction — combined, so during an incident you see which dependencies actually loaded, which are reachable,
          and which are genuinely exploitable right now.
        </Body1>
      </div>

      <div className={styles.pillars}>
        {pillars.map((p) => (
          <Card key={p.name} className={styles.pillar} onClick={() => onNavigate(p.go)}
                onKeyDown={(e) => e.key === "Enter" && onNavigate(p.go)} tabIndex={0} role="button" aria-label={p.name}>
            <div className={styles.pillarTop}>
              <span className={styles.pillarIcon}>{p.icon}</span>
              <Subtitle2>{p.name}</Subtitle2>
            </div>
            <Caption1 className={styles.dim}>{p.desc}</Caption1>
            <div className={styles.pillarStat}>
              <Badge appearance="tint" color="brand">{p.stat}</Badge>
              <ArrowRight16Regular className={styles.dim} />
            </div>
          </Card>
        ))}
      </div>

      <div className={styles.cols}>
        {/* Left: current posture */}
        <div>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline", marginBottom: tokens.spacingVerticalM }}>
            <Title3>Current posture</Title3>
            <Caption1 className={styles.dim}>Source: {source}</Caption1>
          </div>
          <div className={styles.statRow}>
            {([["Findings", total], ["Loaded", loaded], ["Reachable", reachable], ["Known-exploited", kev], ["Act now", actNow]] as [string, number][]).map(([l, n]) => (
              <Card key={l} className={styles.stat}>
                <Caption1 className={styles.dim}>{l}</Caption1>
                <div className={styles.statNum}>{n}</div>
              </Card>
            ))}
          </div>

          <Card>
            <CardHeader header={<Subtitle2>Fix these first</Subtitle2>} description={<Caption1 className={styles.dim}>Ranked by exploitability now, not raw severity.</Caption1>} />
            <div style={{ marginTop: tokens.spacingVerticalS }}>
              {top.map((f) => (
                <div key={f.cve} className={styles.topRow} role="button" tabIndex={0}
                     onClick={() => onOpenCve(f.cve)} onKeyDown={(e) => e.key === "Enter" && onOpenCve(f.cve)}>
                  <div>
                    <Text weight="semibold">{f.distribution}</Text> <Caption1 className={styles.dim}>{f.cve}</Caption1>
                    <div><Caption1 className={styles.dim}>{f.reachable === true ? "reachable" : f.loaded ? "loaded" : "installed"}{f.kev ? " · known exploited" : ""}</Caption1></div>
                  </div>
                  <Badge appearance={f.risk >= 90 ? "filled" : "outline"} color={f.risk >= 90 ? "danger" : f.risk >= 70 ? "important" : f.risk >= 40 ? "warning" : "informative"}>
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

        {/* Right: data intake + runtime context */}
        <div>
          <Card style={{ marginBottom: tokens.spacingHorizontalL }}>
            <Subtitle2 block>Get your data in</Subtitle2>
            <Caption1 className={styles.dim}>Submit a capture and the platform analyzes it — or load an existing report.</Caption1>

            {note && (
              <MessageBar intent={note.intent} style={{ marginTop: tokens.spacingVerticalM }}>
                <MessageBarBody>{note.text}</MessageBarBody>
              </MessageBar>
            )}

            <div className={styles.intakeCard} style={{ marginTop: tokens.spacingVerticalM }}>
              <ScanType20Regular className={styles.intakeIcon} />
              <div className={styles.grow}>
                <Text weight="semibold">Analyze a capture</Text>
                <Body1 block className={styles.dim}>
                  Upload a memory capture and the server recovers its runtime SBOM and correlates it: a core dump, a
                  Windows minidump, a <code>/proc</code> maps file, or a captured module snapshot (JSON).
                </Body1>
                <input ref={captureRef} type="file" accept=".json,.dmp,.core,.bin,.map,.maps,.dump" onChange={onCapture} style={{ display: "none" }} />
                <Button size="small" appearance="primary" icon={analyzing ? <Spinner size="tiny" /> : <ScanType20Regular />}
                        disabled={analyzing} onClick={() => captureRef.current?.click()} style={{ marginTop: tokens.spacingVerticalS }}>
                  {analyzing ? "Analyzing…" : "Analyze a capture…"}
                </Button>
                {!conn && <Caption1 className={styles.dim} style={{ display: "block", marginTop: tokens.spacingVerticalXS }}>Requires sign-in on the Fleet screen.</Caption1>}
              </div>
            </div>

            <div className={styles.intakeCard}>
              <DocumentArrowUp20Regular className={styles.intakeIcon} />
              <div className={styles.grow}>
                <Text weight="semibold">Open an analysis report</Text>
                <Body1 block className={styles.dim}>Already have a findings file? Open it locally — no sign-in, works offline.</Body1>
                <code className={styles.cli}>sentinel-orchestrate --source ./app --json &gt; findings.json</code>
                <Button size="small" onClick={onOpenReport} style={{ marginTop: tokens.spacingVerticalS }}>Open report…</Button>
                <Button size="small" appearance="subtle" onClick={onLoadSample} style={{ marginTop: tokens.spacingVerticalS, marginLeft: tokens.spacingHorizontalS }}>Load sample</Button>
              </div>
            </div>

            <div className={styles.intakeCard}>
              <Server20Regular className={styles.intakeIcon} />
              <div className={styles.grow}>
                <Text weight="semibold">Connect live agents</Text>
                <Body1 block className={styles.dim}>Agents stream what each host has loaded, with container and host context.</Body1>
                <Button size="small" onClick={() => onNavigate("fleet")} style={{ marginTop: tokens.spacingVerticalS }}>Go to Fleet</Button>
              </div>
            </div>

            <div className={styles.intakeCard} style={{ borderBottom: "none" }}>
              <Clock20Regular className={styles.intakeIcon} />
              <div className={styles.grow}>
                <Text weight="semibold">Load an incident timeline</Text>
                <Body1 block className={styles.dim}>Reconstructed events — library loads, injections, privilege escalations.</Body1>
                <Button size="small" onClick={() => onNavigate("timeline")} style={{ marginTop: tokens.spacingVerticalS }}>Go to Timeline</Button>
              </div>
            </div>

            <Divider style={{ margin: `${tokens.spacingVerticalM} 0` }} />
            <FeedStatus />
            <Caption1 className={styles.dim} style={{ display: "block", marginTop: tokens.spacingVerticalXS }}>
              No keys needed to analyze; an AI key only enables the assistant.
            </Caption1>
            <Button appearance="subtle" icon={<Open16Regular />} iconPosition="after" onClick={() => onNavigate("help")} style={{ alignSelf: "flex-start", marginTop: tokens.spacingVerticalS }}>
              Read the user manual
            </Button>
          </Card>

          <Card>
            <InfoLabel info="Where the analyzed workload runs. Exposure and privilege feed directly into the risk score." size="small">
              <Subtitle2 block>Runtime context</Subtitle2>
            </InfoLabel>
            <div className={styles.ctxChips}>
              {ctx.internet_exposed && <Badge appearance="filled" color="danger">Internet-exposed</Badge>}
              {ctx.root && <Badge appearance="filled" color="important">Runs as root</Badge>}
              {ctx.privileged && <Badge appearance="filled" color="important">Privileged</Badge>}
              {ctx.in_container ? <Badge appearance="tint" color="brand" icon={<Cube20Regular />}>Container: {ctx.container || "yes"}</Badge> : <Badge appearance="outline">Host workload</Badge>}
              {ctx.pod && <Badge appearance="outline">Pod: {ctx.pod}</Badge>}
              {ctx.host && <Badge appearance="outline">Node: {ctx.host}</Badge>}
              {ctx.criticality && <Badge appearance="outline">Criticality: {ctx.criticality}</Badge>}
              {Object.keys(ctx).length === 0 && <Caption1 className={styles.dim}>No host context in this report.</Caption1>}
            </div>
          </Card>
        </div>
      </div>
    </div>
  );
}
