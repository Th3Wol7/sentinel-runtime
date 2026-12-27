import {
  makeStyles, tokens, shorthands,
  Card, CardHeader, Button, Badge, Text, Title2, Subtitle2, Body1, Caption1, InfoLabel, Divider,
  Table, TableHeader, TableRow, TableHeaderCell, TableBody, TableCell,
} from "@fluentui/react-components";
import { ScanType20Regular } from "@fluentui/react-icons";
import { Finding, HostContext, Recovered, urgency, urgencyLevel, severityWord } from "../data";
import { AnalyzeDialog } from "./AnalyzeDialog";
import { ContainerGraph } from "./ContainerGraph";

const useStyles = makeStyles({
  head: { marginBottom: tokens.spacingVerticalL },
  dim: { color: tokens.colorNeutralForeground3 },
  cols: { display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(260px, 1fr))", gap: tokens.spacingHorizontalL },
  mono: { fontFamily: tokens.fontFamilyMonospace, fontSize: tokens.fontSizeBase200, fontVariantNumeric: "slashed-zero" },
  row: { cursor: "pointer" },
  chips: { display: "flex", flexWrap: "wrap", gap: tokens.spacingHorizontalS, marginTop: tokens.spacingVerticalM },
  pill: { ...shorthands.padding(tokens.spacingVerticalXS, tokens.spacingHorizontalS), backgroundColor: tokens.colorNeutralBackground3, borderRadius: tokens.borderRadiusSmall, marginBottom: tokens.spacingVerticalXS, fontFamily: tokens.fontFamilyMonospace, fontSize: tokens.fontSizeBase200 },
  bucket: { marginBottom: tokens.spacingVerticalL },
});

function heading(styles: ReturnType<typeof useStyles>, title: string, blurb: string) {
  return (
    <div className={styles.head}>
      <Title2 block>{title}</Title2>
      <Body1 block className={styles.dim}>{blurb}</Body1>
    </div>
  );
}

const urgencyBadge = (f: Finding) => (
  <Badge appearance={urgencyLevel(f.risk) === "critical" ? "filled" : "outline"}
         color={f.risk >= 90 ? "danger" : f.risk >= 70 ? "important" : f.risk >= 40 ? "warning" : "informative"}>
    {urgency(f.risk)} {f.risk}
  </Badge>
);

// 1 ── Memory Forensics ───────────────────────────────────────────────
export function MemoryForensics({ recovered, source, onFindings }: {
  recovered: Recovered; source: string; onFindings: (f: Finding[], src: string, rec: Recovered) => void;
}) {
  const styles = useStyles();
  const versions = recovered?.versions || {};
  return (
    <div>
      {heading(styles, "Memory Forensics", "What a process actually loaded, recovered from a capture - not a manifest. Submit a core dump, Windows minidump, /proc maps, or a snapshot.")}
      <AnalyzeDialog onFindings={(f, src) => onFindings(f, src, recovered)}>
        <Button appearance="primary" icon={<ScanType20Regular />}>Analyze a capture…</Button>
      </AnalyzeDialog>

      {!recovered ? (
        <Body1 block className={styles.dim} style={{ marginTop: tokens.spacingVerticalXL }}>
          No capture analyzed yet. Analyze one above and its recovered contents appear here. Current source: {source}.
        </Body1>
      ) : (
        <div className={styles.cols} style={{ marginTop: tokens.spacingVerticalL }}>
          <Card>
            <Subtitle2 block>Distributions ({recovered.distributions?.length || 0})</Subtitle2>
            <Caption1 className={styles.dim}>Packages recovered from dist-info, with versions.</Caption1>
            <div style={{ marginTop: tokens.spacingVerticalM }}>
              {(recovered.distributions || []).map((d) => (
                <div key={d} className={styles.pill}>{d}{versions[d] ? ` ${versions[d]}` : ""}</div>
              ))}
            </div>
          </Card>
          <Card>
            <Subtitle2 block>Python modules ({recovered.python_top_level?.length || 0})</Subtitle2>
            <Caption1 className={styles.dim}>Top-level imports resident in memory.</Caption1>
            <div style={{ marginTop: tokens.spacingVerticalM }}>
              {(recovered.python_top_level || []).map((m) => <div key={m} className={styles.pill}>{m}</div>)}
            </div>
          </Card>
          <Card>
            <Subtitle2 block>Native libraries ({recovered.shared_objects?.length || 0})</Subtitle2>
            <Caption1 className={styles.dim}>Shared objects (.so / .dll) mapped in.</Caption1>
            <div style={{ marginTop: tokens.spacingVerticalM }}>
              {(recovered.shared_objects || []).map((s) => <div key={s} className={styles.pill}>{s}</div>)}
            </div>
          </Card>
        </div>
      )}
    </div>
  );
}

// 2 ── Runtime SBOM ───────────────────────────────────────────────────
export function RuntimeSBOM({ findings, onOpenCve }: { findings: Finding[]; onOpenCve: (cve: string) => void }) {
  const styles = useStyles();
  const byPkg = new Map<string, { version: string; loaded: boolean; vulns: Finding[] }>();
  for (const f of findings) {
    const key = f.distribution;
    const e = byPkg.get(key) || { version: f.version, loaded: f.loaded, vulns: [] };
    e.vulns.push(f); e.loaded = e.loaded || f.loaded;
    byPkg.set(key, e);
  }
  const rows = [...byPkg.entries()].sort((a, b) => Math.max(...b[1].vulns.map((v) => v.risk)) - Math.max(...a[1].vulns.map((v) => v.risk)));
  return (
    <div>
      {heading(styles, "Runtime SBOM", "The bill of materials from the loaded set, not the installed set. A component resident in memory is attack surface; one merely installed is not.")}
      <Table>
        <TableHeader><TableRow>
          <TableHeaderCell>Component</TableHeaderCell>
          <TableHeaderCell><InfoLabel info="Resident in memory (loaded) vs installed on disk only.">Runtime status</InfoLabel></TableHeaderCell>
          <TableHeaderCell>Vulnerabilities</TableHeaderCell>
          <TableHeaderCell>Top risk</TableHeaderCell>
        </TableRow></TableHeader>
        <TableBody>
          {rows.map(([pkg, e]) => {
            const top = e.vulns.reduce((m, v) => (v.risk > m.risk ? v : m));
            return (
              <TableRow key={pkg} className={styles.row} onClick={() => onOpenCve(top.cve)}>
                <TableCell><Text weight="semibold">{pkg}</Text> <Caption1 className={styles.dim}>{e.version}</Caption1></TableCell>
                <TableCell><Badge appearance="tint" color={e.loaded ? "success" : "informative"}>{e.loaded ? "Loaded" : "Installed only"}</Badge></TableCell>
                <TableCell>{e.vulns.length}</TableCell>
                <TableCell>{urgencyBadge(top)}</TableCell>
              </TableRow>
            );
          })}
        </TableBody>
      </Table>
    </div>
  );
}

// 3 ── Reachability ───────────────────────────────────────────────────
export function Reachability({ findings, onOpenCve }: { findings: Finding[]; onOpenCve: (cve: string) => void }) {
  const styles = useStyles();
  const buckets: [string, string, Finding[]][] = [
    ["Reachable", "A path exists from an entry point to the vulnerable code - fix first.", findings.filter((f) => f.reachable === true)],
    ["Not reached", "Loaded, but the vulnerable function is never called - deprioritised.", findings.filter((f) => f.reachable === false)],
    ["Not assessed", "Reachability unknown. Add the app source when analyzing to resolve it.", findings.filter((f) => f.reachable == null)],
  ];
  return (
    <div>
      {heading(styles, "Reachability", "Whether each vulnerability's code is actually reachable - via the static call graph and runtime traces. This is the false positive the platform removes.")}
      {buckets.map(([title, blurb, items]) => (
        <Card key={title} className={styles.bucket}>
          <CardHeader header={<Subtitle2>{title} ({items.length})</Subtitle2>} description={<Caption1 className={styles.dim}>{blurb}</Caption1>} />
          {items.length === 0 ? <Caption1 className={styles.dim} style={{ marginTop: tokens.spacingVerticalS }}>None.</Caption1> :
            items.map((f) => (
              <div key={f.cve} className={styles.row} onClick={() => onOpenCve(f.cve)}
                   style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: `${tokens.spacingVerticalS} 0`, borderBottom: `1px solid ${tokens.colorNeutralStroke2}` }}>
                <div>
                  <Text weight="semibold">{f.distribution} {f.version}</Text> <Caption1 className={styles.dim}>{f.cve}</Caption1>
                  {f.evidence && <div className={styles.mono}>{f.evidence.join("  →  ")}</div>}
                </div>
                {urgencyBadge(f)}
              </div>
            ))}
        </Card>
      ))}
    </div>
  );
}

// 4 ── Container Awareness ────────────────────────────────────────────
export function ContainerAwareness({ findings, onOpenCve }: { findings: Finding[]; onOpenCve: (cve: string) => void }) {
  const styles = useStyles();
  const ctx: HostContext = findings.find((f) => f.context)?.context || {};
  return (
    <div>
      {heading(styles, "Container Awareness", "The workload's container, pod, and host posture - resolved to a process and folded into the risk, because the same flaw matters more on an exposed, privileged container.")}

      <Card style={{ marginBottom: tokens.spacingVerticalL }}>
        <Subtitle2 block>Topology</Subtitle2>
        <Caption1 className={styles.dim}>Internet exposure to the workload and its vulnerable components. Scroll to zoom, drag to pan, click a component to open it.</Caption1>
        <div style={{ marginTop: tokens.spacingVerticalM }}><ContainerGraph findings={findings} onOpenCve={onOpenCve} /></div>
      </Card>

      <Card>
        <Subtitle2 block>Runtime context</Subtitle2>
        <div className={styles.chips}>
          {ctx.internet_exposed && <Badge appearance="filled" color="danger">Internet-exposed</Badge>}
          {ctx.root && <Badge appearance="filled" color="important">Runs as root</Badge>}
          {ctx.privileged && <Badge appearance="filled" color="important">Privileged container</Badge>}
          {ctx.in_container ? <Badge appearance="tint" color="brand">Container: {ctx.container || "yes"}</Badge> : <Badge appearance="outline">Host workload</Badge>}
          {ctx.pod && <Badge appearance="outline">Pod: {ctx.pod}</Badge>}
          {ctx.host && <Badge appearance="outline">Node: {ctx.host}</Badge>}
          {ctx.criticality && <Badge appearance="outline">Criticality: {ctx.criticality}</Badge>}
          {Object.keys(ctx).length === 0 && <Caption1 className={styles.dim}>No host context in this report.</Caption1>}
        </div>
        <Divider style={{ margin: `${tokens.spacingVerticalL} 0` }} />
        <Caption1 className={styles.dim}>
          Agents and the resolver map a container or Kubernetes pod to its host PID (via docker / crictl / cgroup) so a
          capture can be taken and attributed to the right workload. Exposure and privilege above each add to the
          runtime risk of every finding on this workload.
        </Caption1>
      </Card>
    </div>
  );
}

// 5 ── Exploit Prediction ─────────────────────────────────────────────
export function ExploitPrediction({ findings, onOpenCve }: { findings: Finding[]; onOpenCve: (cve: string) => void }) {
  const styles = useStyles();
  const rows = [...findings].sort((a, b) => Number(b.kev) - Number(a.kev) || (b.epss ?? 0) - (a.epss ?? 0));
  return (
    <div>
      {heading(styles, "Exploit Prediction", "What is actually being weaponised - EPSS likelihood plus the CISA KEV catalog - so you prioritise by real-world exploitation, not just severity.")}
      <Table>
        <TableHeader><TableRow>
          <TableHeaderCell>Component</TableHeaderCell>
          <TableHeaderCell><InfoLabel info="On CISA's Known Exploited Vulnerabilities list - seen in real attacks.">Known exploited</InfoLabel></TableHeaderCell>
          <TableHeaderCell><InfoLabel info="EPSS: predicted probability of exploitation in the wild within 30 days.">EPSS</InfoLabel></TableHeaderCell>
          <TableHeaderCell>Severity</TableHeaderCell>
          <TableHeaderCell>Risk</TableHeaderCell>
        </TableRow></TableHeader>
        <TableBody>
          {rows.map((f) => (
            <TableRow key={f.cve + f.distribution} className={styles.row} onClick={() => onOpenCve(f.cve)}>
              <TableCell><Text weight="semibold">{f.distribution}</Text> <Caption1 className={styles.dim}>{f.cve}</Caption1></TableCell>
              <TableCell>{f.kev ? <Badge appearance="filled" color="danger">KEV - act now</Badge> : <Caption1 className={styles.dim}>Not listed</Caption1>}</TableCell>
              <TableCell><span className={styles.mono}>{Math.round((f.epss ?? 0) * 100)}%</span></TableCell>
              <TableCell>{severityWord(f.severity)}{f.maturity ? ` · ${f.maturity}` : ""}</TableCell>
              <TableCell>{urgencyBadge(f)}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}
