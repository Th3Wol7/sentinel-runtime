import { useMemo, useState } from "react";
import {
  makeStyles, tokens, shorthands,
  Card, CardHeader, Button, Badge, Text, Subtitle2, Body1, Caption1, InfoLabel, Divider,
  Table, TableHeader, TableRow, TableHeaderCell, TableBody, TableCell,
} from "@fluentui/react-components";
import { ScanType20Regular, ChevronRight16Regular, ChevronDown16Regular } from "@fluentui/react-icons";
import { OnAnalysis, Analysis, unobserved, inventoryRows, Anomaly, Assessment, Finding, HostContext, Recovered, urgency, urgencyLevel, severityWord } from "../data";

// Shared click-to-sort for the data grids. Fluent TableHeaderCell renders the
// accessible sort button + aria-sort when given sortDirection.
type Sort = { col: string; dir: "asc" | "desc" };
const SEV_RANK: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };

function sortRows<T>(rows: T[], sort: Sort, val: (r: T, col: string) => number | string): T[] {
  return [...rows].sort((a, b) => {
    const av = val(a, sort.col), bv = val(b, sort.col);
    const c = av < bv ? -1 : av > bv ? 1 : 0;
    return sort.dir === "asc" ? c : -c;
  });
}

function SortHeader({ label, col, sort, setSort, info }: {
  label: string; col: string; sort: Sort; setSort: (f: (s: Sort) => Sort) => void; info?: string;
}) {
  const active = sort.col === col;
  return (
    <TableHeaderCell
      sortDirection={active ? (sort.dir === "asc" ? "ascending" : "descending") : undefined}
      onClick={() => setSort((s) => ({ col, dir: s.col === col && s.dir === "desc" ? "asc" : "desc" }))}>
      {info ? <InfoLabel info={info} size="small">{label}</InfoLabel> : label}
    </TableHeaderCell>
  );
}
import { AnalyzeDialog } from "./AnalyzeDialog";
import { ContainerGraph } from "./ContainerGraph";

const useStyles = makeStyles({
  head: { marginBottom: tokens.spacingVerticalL },
  dim: { color: tokens.colorNeutralForeground3 },
  cols: { display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(260px, 1fr))", gap: tokens.spacingHorizontalL },
  mono: { fontFamily: tokens.fontFamilyMonospace, fontSize: tokens.fontSizeBase200, fontVariantNumeric: "slashed-zero" },
  row: { cursor: "pointer" },
  pkgToggle: { display: "flex", alignItems: "center", gap: tokens.spacingHorizontalXS, cursor: "pointer" },
  sub: { marginTop: tokens.spacingVerticalXS, paddingLeft: "22px", display: "flex", flexDirection: "column", gap: "2px" },
  subRow: { display: "flex", alignItems: "center", gap: tokens.spacingHorizontalS, cursor: "pointer", ...shorthands.padding("2px", "0") },
  chips: { display: "flex", flexWrap: "wrap", gap: tokens.spacingHorizontalS, marginTop: tokens.spacingVerticalM },
  capBar: { display: "flex", flexWrap: "wrap", gap: tokens.spacingHorizontalXXL, ...shorthands.padding(tokens.spacingVerticalM, tokens.spacingHorizontalL), marginTop: tokens.spacingVerticalL, backgroundColor: tokens.colorNeutralBackground2, ...shorthands.border("1px", "solid", tokens.colorNeutralStroke2), borderRadius: tokens.borderRadiusMedium },
  capItem: { display: "flex", flexDirection: "column", gap: "2px", minWidth: 0 },
  capNum: { fontSize: "22px", lineHeight: 1, fontWeight: tokens.fontWeightBold, fontVariantNumeric: "slashed-zero tabular-nums" },
  assess: { marginTop: tokens.spacingVerticalL },
  assessHead: { display: "flex", alignItems: "center", gap: tokens.spacingHorizontalM, flexWrap: "wrap", marginBottom: tokens.spacingVerticalS },
  section: { marginTop: tokens.spacingVerticalM },
  chain: { margin: `${tokens.spacingVerticalS} 0 0`, paddingLeft: tokens.spacingHorizontalXL, display: "flex", flexDirection: "column", gap: tokens.spacingVerticalXS },
  caveat: { marginTop: tokens.spacingVerticalM, color: tokens.colorNeutralForeground3, fontStyle: "italic" },
  anomalyRow: { display: "flex", gap: tokens.spacingHorizontalM, alignItems: "flex-start", ...shorthands.padding(tokens.spacingVerticalS, "0"), ...shorthands.borderBottom("1px", "solid", tokens.colorNeutralStroke2) },
  pill: { ...shorthands.padding(tokens.spacingVerticalXS, tokens.spacingHorizontalS), backgroundColor: tokens.colorNeutralBackground3, borderRadius: tokens.borderRadiusSmall, marginBottom: tokens.spacingVerticalXS, fontFamily: tokens.fontFamilyMonospace, fontSize: tokens.fontSizeBase200 },
  bucket: { marginBottom: tokens.spacingVerticalL },
});

function heading(styles: ReturnType<typeof useStyles>, blurb: string) {
  return (
    <div className={styles.head}>
      <Body1 block className={styles.dim}>{blurb}</Body1>
    </div>
  );
}

const urgencyBadge = (f: Finding) => (
  <Badge appearance={urgencyLevel(f.risk) === "critical" ? "filled" : "outline"}
         color={(f.risk ?? -1) >= 90 ? "danger" : (f.risk ?? -1) >= 70 ? "important" : (f.risk ?? -1) >= 40 ? "warning" : "informative"}>
    {urgency(f.risk)} {f.risk}
  </Badge>
);

const VERDICT: Record<Assessment["verdict"], { label: string; color: "danger" | "warning" | "important" | "success" }> = {
  compromised: { label: "Compromised", color: "danger" },
  suspicious: { label: "Suspicious", color: "important" },
  exposed: { label: "Exposed — no breach evidence", color: "warning" },
  no_evidence: { label: "No compromise evidence", color: "success" },
};
const ANOMALY_LABEL: Record<string, string> = {
  floating_header: "Reflectively loaded module",
  unbacked_exec: "Injected executable memory",
  rwx: "Writable + executable memory",
  suspicious_backing: "Code from an untrusted location",
  hidden_module: "Hidden / unlinked module",
  inline_hook: "Inline hook / patched code",
  module_tampering: "Tampered module (hash mismatch)",
  unknown_module: "Unrecognized module",
  signature: "Malware signature",
};
const confColor = (c: string) => (c === "high" ? "danger" : c === "medium" ? "warning" : "informative") as "danger" | "warning" | "informative";

function assessmentCard(a: Assessment, styles: ReturnType<typeof useStyles>) {
  const v = VERDICT[a.verdict];
  return (
    <Card className={styles.assess}>
      <div className={styles.assessHead}>
        <Badge appearance="filled" color={v.color} size="large">{v.label}</Badge>
        <Caption1 className={styles.dim}>{a.confidence} confidence · compromise score {a.score}/100</Caption1>
      </div>
      <Body1 block>{a.summary}</Body1>
      <Subtitle2 block className={styles.section}>Evidence chain</Subtitle2>
      <ol className={styles.chain}>{a.chain.map((c, i) => <li key={i}><Body1>{c}</Body1></li>)}</ol>
      {a.caveats.map((c, i) => <Caption1 key={i} block className={styles.caveat}>{c}</Caption1>)}
    </Card>
  );
}

function anomaliesCard(recovered: NonNullable<Recovered>, styles: ReturnType<typeof useStyles>) {
  const anomalies = recovered.anomalies ?? [];
  return (
    <Card style={{ marginTop: tokens.spacingVerticalL }}>
      <Subtitle2 block>Memory anomalies ({anomalies.length})</Subtitle2>
      <Caption1 className={styles.dim}>Regions that should not exist in a healthy process.</Caption1>
      <div style={{ marginTop: tokens.spacingVerticalM }}>
        {anomalies.map((an: Anomaly, i: number) => (
          <div key={i} className={styles.anomalyRow}>
            <Badge appearance="outline" color={confColor(an.confidence)}>{an.confidence}</Badge>
            <div>
              <Text weight="semibold">{ANOMALY_LABEL[an.kind] || an.kind}</Text>
              <Body1 block className={styles.mono}>{an.detail}</Body1>
            </div>
          </div>
        ))}
      </div>
      {recovered.signature_hits && recovered.signature_hits.length > 0 && (
        <Caption1 block className={styles.dim} style={{ marginTop: tokens.spacingVerticalS }}>Signature hits: {recovered.signature_hits.join(", ")}</Caption1>
      )}
      {recovered.iocs && recovered.iocs.length > 0 && (
        <Caption1 block className={styles.dim}>Indicators: {recovered.iocs.map((i) => i.value).join("  ·  ")}</Caption1>
      )}
    </Card>
  );
}

// 1 ── Memory Forensics ───────────────────────────────────────────────
export function MemoryForensics({ analysis, source, onFindings }: {
  analysis: Analysis; source: string; onFindings: OnAnalysis;
}) {
  const styles = useStyles();
  const { recovered, inventory } = analysis;
  const distributions = inventory.filter(c => c.kind === "distribution");
  const native = inventory.filter(c => c.kind === "shared_object");
  const modules = inventory.flatMap(c => c.load_evidence).sort();
  return (
    <div>
      {heading(styles, "What a process actually loaded, recovered from a capture - not a manifest. Submit a core dump, Windows minidump, /proc maps, or a snapshot.")}
      <AnalyzeDialog onFindings={onFindings}>
        <Button appearance="primary" icon={<ScanType20Regular />}>Analyze a capture…</Button>
      </AnalyzeDialog>

      {!recovered ? (
        <Body1 block className={styles.dim} style={{ marginTop: tokens.spacingVerticalXL }}>
          No capture analyzed yet. Analyze one above and its recovered contents appear here. Current source: {source}.
        </Body1>
      ) : (
        <>
        {recovered.assessment && assessmentCard(recovered.assessment, styles)}
        {recovered.anomalies && recovered.anomalies.length > 0 && anomaliesCard(recovered, styles)}
        <div className={styles.capBar}>
          <div className={styles.capItem}><Caption1 className={styles.dim}>Capture source</Caption1><span className={styles.mono}>{source}</span></div>
          <div className={styles.capItem}><Caption1 className={styles.dim}>Distributions</Caption1><span className={styles.capNum}>{distributions.length}</span></div>
          <div className={styles.capItem}><Caption1 className={styles.dim}>Python modules</Caption1><span className={styles.capNum}>{modules.length}</span></div>
          <div className={styles.capItem}><Caption1 className={styles.dim}>Native libraries</Caption1><span className={styles.capNum}>{native.length}</span></div>
        </div>
        <div className={styles.cols} style={{ marginTop: tokens.spacingVerticalL }}>
          <Card>
            <Subtitle2 block>Distributions ({distributions.length})</Subtitle2>
            <Caption1 className={styles.dim}>Submitted distributions with available versions.</Caption1>
            <div style={{ marginTop: tokens.spacingVerticalM }}>
              {distributions.map((d) => (
                <div key={d.ref} className={styles.pill}>{d.name}{d.version ? ` ${d.version}` : ""}</div>
              ))}
            </div>
          </Card>
          <Card>
            <Subtitle2 block>Python modules ({modules.length})</Subtitle2>
            <Caption1 className={styles.dim}>Top-level imports resident in memory.</Caption1>
            <div style={{ marginTop: tokens.spacingVerticalM }}>
              {modules.map((m) => <div key={m} className={styles.pill}>{m}</div>)}
            </div>
          </Card>
          <Card>
            <Subtitle2 block>Native libraries ({native.length})</Subtitle2>
            <Caption1 className={styles.dim}>Shared objects (.so / .dll) mapped in.</Caption1>
            <div style={{ marginTop: tokens.spacingVerticalM }}>
              {native.map((s) => <div key={s.ref} className={styles.pill}>{s.name}</div>)}
            </div>
          </Card>
        </div>
        </>
      )}
    </div>
  );
}

// 2 ── Runtime SBOM ───────────────────────────────────────────────────
export function RuntimeSBOM({ analysis, onOpenCve }: { analysis: Analysis; onOpenCve: (cve: string) => void }) {
  const styles = useStyles();
  const [sort, setSort] = useState<Sort>({ col: "kind", dir: "desc" });
  const [filter, setFilter] = useState("All");
  const [open, setOpen] = useState<Set<string>>(new Set());
  const toggle = (pkg: string) => setOpen((s) => { const n = new Set(s); n.has(pkg) ? n.delete(pkg) : n.add(pkg); return n; });
  const rows = useMemo(() => sortRows(inventoryRows(analysis).map(row => ({
    ...row, top: row.vulns.reduce<Finding | undefined>((best, f) => !best || (best.risk ?? -1) < (f.risk ?? -1) ? f : best, undefined),
  })), sort, (r, c) => c === "kind" ? Number(r.kind === "distribution") :
    c === "component" ? r.name.toLowerCase() : c === "status" ? Number(r.loaded) :
    c === "count" ? r.vulns.length : r.top?.risk ?? -1), [analysis, sort]);
  const groups: Record<string, typeof rows> = {
    All: rows,
    Packages: rows.filter(c => c.kind === "distribution"),
    Loaded: rows.filter(c => c.loaded),
    Traced: rows.filter(c => c.executed),
    "Dynamic imports": rows.filter(c => c.dynamic_imports?.length),
    "Installed without observed activity": rows.filter(unobserved),
    Unresolved: rows.filter(c => c.attribution === "unresolved"),
  };
  const build = analysis.comparison;
  const target = analysis.metadata?.target;
  const changes = build?.components.filter(c => c.status !== "matched") ?? [];
  if (!rows.length && !build) return <Body1>No inventory available. Analyze the original capture to recover components.</Body1>;
  return (
    <div>
      <Card className={styles.head}>
        <Subtitle2>{rows.length} components / {analysis.findings.length} advisory matches</Subtitle2>
        <Body1>Coverage: {analysis.metadata?.feed_scope ?? "unknown"} ({analysis.metadata?.advisory_coverage ?? "coverage unknown"}). Missing activity in this run cannot prove a package is unused.</Body1>
        {analysis.metadata?.timestamp && <Caption1>Captured {analysis.metadata.timestamp}</Caption1>}
        {target?.instance_id && <details style={{ overflowWrap: "anywhere" }}>
          <summary>Workload instance {target.instance_id.slice(0, 12)}</summary>
          <Caption1 block>{target.instance_id}</Caption1>
          <Caption1 block>Started {target.started_at ?? "unknown"} / Container {target.container_id ?? "unknown"}</Caption1>
        </details>}
        {build ? <details open={changes.length > 0}>
          <summary style={{ cursor: "pointer" }}>Build comparison / {build.components.length - changes.length} matching PyPI packages / {changes.length} to review</summary>
          <Caption1 block style={{ overflowWrap: "anywhere" }}>Build SHA-256 {build.build_hash}</Caption1>
          <Caption1 block>Excluded {build.files_skipped} files and {build.skipped.length} other components. Build-only means absent from the capture inventory.</Caption1>
          {changes.length > 0 && <Table aria-label="Build differences">
            <TableHeader><TableRow>{["Distribution", "Build", "Runtime", "Result"].map(label =>
              <TableHeaderCell key={label}>{label}</TableHeaderCell>)}</TableRow></TableHeader>
            <TableBody>{changes.map(c => <TableRow key={c.name}>
              <TableCell>{c.name}</TableCell><TableCell>{c.build_versions.join(", ") || "Unknown"}</TableCell>
              <TableCell>{c.runtime_version ?? "Unknown"}</TableCell><TableCell>{c.status.replace("_", " ")}</TableCell>
            </TableRow>)}</TableBody>
          </Table>}
        </details> : analysis.metadata?.feed_scope === "inventory only" ? <Caption1>CommonJS cache at exit. Advisory matching and build comparison unavailable.</Caption1> : <Caption1>No build comparison. Include CycloneDX JSON when analyzing a capture.</Caption1>}
        <div className={styles.chips}>{Object.entries(groups).map(([name, items]) =>
          <Button size="small" key={name} aria-pressed={filter === name} appearance={filter === name ? "primary" : "secondary"}
            onClick={() => setFilter(name)}>{name} ({items.length})</Button>)}</div>
        <Caption1>{groups[filter].length ? "Expand a component for attribution, trace evidence and advisories." : "No components match this filter."}</Caption1>
      </Card>
      <Table sortable>
        <TableHeader><TableRow>
          <SortHeader label="Component" col="component" sort={sort} setSort={setSort} />
          <SortHeader label="Runtime status" col="status" sort={sort} setSort={setSort} info="A missing load observation does not prove inactivity." />
          <SortHeader label="Vulnerabilities" col="count" sort={sort} setSort={setSort} />
          <SortHeader label="Top risk" col="risk" sort={sort} setSort={setSort} />
        </TableRow></TableHeader>
        <TableBody>
          {groups[filter].map((e) => {
            const isOpen = open.has(e.ref);
            return (
              <TableRow key={e.ref}>
                <TableCell>
                  <div className={styles.pkgToggle} role="button" tabIndex={0} aria-expanded={isOpen}
                       onClick={() => toggle(e.ref)} onKeyDown={(ev) => ev.key === "Enter" && toggle(e.ref)}>
                    {isOpen ? <ChevronDown16Regular /> : <ChevronRight16Regular />}
                    <Text weight="semibold">{e.name}</Text> <Caption1 className={styles.dim}>{e.version ?? "Version unknown"} · {e.ecosystem === "npm" ? "npm " + e.kind : e.kind.replace("_", " ")}</Caption1>
                  </div>
                  {isOpen && (
                    <div className={styles.sub} style={{ overflowWrap: "anywhere" }}>
                      <Caption1 block>Attribution: {e.attribution?.replaceAll("_", " ") ?? "unknown"}</Caption1>
                      {e.dynamic_imports?.length ? <Caption1 block>import_module: {e.dynamic_imports.join(", ")}</Caption1> : null}
                      {Object.entries(e.files ?? {}).map(([name, records]) => <details key={name}>
                        <summary>{name} / {records.length} files</summary>
                        {records.map(r => <Caption1 block key={r.file}>{r.file} / {r.hash_checked ? "RECORD hash matched" : "RECORD hash unchecked"} / SHA-256 {r.sha256}</Caption1>)}
                      </details>)}
                      <Caption1 block>{e.load_evidence.join(", ") || (e.loaded ? "Native mapping" : "No snapshot load evidence")}</Caption1>
                      {e.executed && <Caption1 block>Traced in {e.trace_evidence.join(", ")}</Caption1>}
                      {e.vulns.map((v) => (
                        <div key={v.cve} className={styles.subRow} role="button" tabIndex={0}
                             onClick={() => onOpenCve(v.cve)} onKeyDown={(ev) => ev.key === "Enter" && onOpenCve(v.cve)}>
                          <span className={styles.mono}>{v.cve}</span>
                          <Caption1 className={styles.dim}>{urgency(v.risk)} {v.risk}{v.reachable === true ? " · reachable" : ""}</Caption1>
                        </div>
                      ))}
                    </div>
                  )}
                </TableCell>
                <TableCell><Badge appearance="tint" color={e.loaded ? "success" : "informative"}>{e.executed ? (e.loaded ? "Loaded + executed" : "Executed") : e.loaded ? "Loaded" : e.installed ? "Installed" : "Load unconfirmed"}</Badge>{!!e.dynamic_imports?.length && <Badge appearance="outline">Dynamic</Badge>}</TableCell>
                <TableCell>{e.correlation === "unchecked" ? (e.unchecked_reason ? "Unchecked / " + e.unchecked_reason : "Unchecked") : e.vulns.length || "No match"}</TableCell>
                <TableCell>{e.top ? urgencyBadge(e.top) : "—"}</TableCell>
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
    ["Call observed", "A listed symbol appeared in the trace.", findings.filter(f => f.observed_calls?.length)],
    ["Path found", "Check the detection method for supporting evidence.", findings.filter(f => f.reachable === true && !f.observed_calls?.length)],
    ["No path found", "No static path found. Runtime execution remains possible.", findings.filter((f) => f.reachable === false)],
    ["Not assessed", "No path assessment. Static analysis requires application source and a mapped symbol.", findings.filter((f) => f.reachable == null)],
  ];
  return (
    <div>
      {heading(styles, "Review observed calls separately from possible static paths.")}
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
export function ContainerAwareness({ context, findings, onOpenCve }: { context?: HostContext; findings: Finding[]; onOpenCve: (cve: string) => void }) {
  const styles = useStyles();
  const ctx = context ?? findings.find((f) => f.context)?.context ?? {};
  return (
    <div>
      {heading(styles, "The workload's container, pod, and host posture - resolved to a process and folded into the risk, because the same flaw matters more on an exposed, privileged container.")}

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
  const [sort, setSort] = useState<Sort>({ col: "kev", dir: "desc" });
  const rows = useMemo(() => sortRows(findings, sort, (f, c) =>
    c === "component" ? f.distribution.toLowerCase()
      : c === "kev" ? Number(f.kev) * 1000 + (f.epss ?? 0) // KEV first, then EPSS
      : c === "epss" ? (f.epss ?? 0)
      : c === "severity" ? (SEV_RANK[(f.severity || "").toUpperCase()] ?? 0)
      : f.risk ?? -1), [findings, sort]);
  return (
    <div>
      {heading(styles, "EPSS and CISA KEV values appear only when supplied by the feed.")}
      <Table sortable>
        <TableHeader><TableRow>
          <SortHeader label="Component" col="component" sort={sort} setSort={setSort} />
          <SortHeader label="Known exploited" col="kev" sort={sort} setSort={setSort} info="On CISA's Known Exploited Vulnerabilities list - seen in real attacks." />
          <SortHeader label="EPSS" col="epss" sort={sort} setSort={setSort} info="EPSS: predicted probability of exploitation in the wild within 30 days." />
          <SortHeader label="Severity" col="severity" sort={sort} setSort={setSort} />
          <SortHeader label="Risk" col="risk" sort={sort} setSort={setSort} />
        </TableRow></TableHeader>
        <TableBody>
          {rows.map((f) => (
            <TableRow key={f.cve + f.distribution} className={styles.row} onClick={() => onOpenCve(f.cve)}>
              <TableCell><Text weight="semibold">{f.distribution}</Text> <Caption1 className={styles.dim}>{f.cve}</Caption1></TableCell>
              <TableCell>{f.kev ? <Badge appearance="filled" color="danger">KEV - act now</Badge> : <Caption1 className={styles.dim}>{f.kev === false ? "Not listed" : "Unknown"}</Caption1>}</TableCell>
              <TableCell><span className={styles.mono}>{f.epss == null ? "Unknown" : Math.round(f.epss * 100) + "%"}</span></TableCell>
              <TableCell>{severityWord(f.severity)}{f.maturity ? ` · ${f.maturity}` : ""}</TableCell>
              <TableCell>{urgencyBadge(f)}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}
