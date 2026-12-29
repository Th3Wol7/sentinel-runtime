import { useMemo, useState } from "react";
import {
  makeStyles, tokens, shorthands,
  Badge, Text, Title3, Subtitle2, Body1, Caption1, Divider, Button, InfoLabel,
  ProgressBar, Field, mergeClasses, ToggleButton,
} from "@fluentui/react-components";
import { ShieldTask20Regular, Open16Regular } from "@fluentui/react-icons";
import {
  Finding, byPriority, urgency, urgencyLevel, activityLabel, reachLabel, reachSentence,
  affectedArea, componentOf, riskFactors, SAMPLE,
} from "../data";

const LEVEL_COLOR: Record<string, string> = {
  critical: tokens.colorPaletteRedForeground1,
  severe: tokens.colorPaletteDarkOrangeForeground1,
  elevated: tokens.colorPaletteYellowForeground2,
  low: tokens.colorNeutralForeground3,
};

const useStyles = makeStyles({
  toolbar: { display: "flex", alignItems: "center", gap: tokens.spacingHorizontalS, flexWrap: "wrap", marginBottom: tokens.spacingVerticalL },
  split: { display: "grid", gridTemplateColumns: "minmax(300px, 380px) minmax(0, 1fr)", gap: tokens.spacingHorizontalL, alignItems: "start" },
  single: { gridTemplateColumns: "minmax(0, 1fr)" },
  list: {
    ...shorthands.border("1px", "solid", tokens.colorNeutralStroke2), borderRadius: tokens.borderRadiusLarge,
    overflow: "hidden", backgroundColor: tokens.colorNeutralBackground1,
    maxHeight: "calc(100svh - 190px)", overflowY: "auto",
  },
  listHead: { ...shorthands.padding(tokens.spacingVerticalS, tokens.spacingHorizontalL), backgroundColor: tokens.colorNeutralBackground2, ...shorthands.borderBottom("1px", "solid", tokens.colorNeutralStroke2), position: "sticky", top: 0, zIndex: 1 },
  row: {
    display: "flex", alignItems: "center", gap: tokens.spacingHorizontalM, width: "100%", textAlign: "left",
    ...shorthands.padding(tokens.spacingVerticalM, tokens.spacingHorizontalL), border: "none", borderBottom: `1px solid ${tokens.colorNeutralStroke2}`,
    backgroundColor: "transparent", cursor: "pointer", color: tokens.colorNeutralForeground1,
    ":hover": { backgroundColor: tokens.colorNeutralBackground1Hover },
  },
  rowSel: { backgroundColor: tokens.colorBrandBackground2, ":hover": { backgroundColor: tokens.colorBrandBackground2 } },
  rowRisk: { fontSize: "20px", fontWeight: tokens.fontWeightBold, fontVariantNumeric: "slashed-zero tabular-nums", minWidth: "34px", textAlign: "right" },
  rowGrow: { flex: 1, minWidth: 0 },
  rowMeta: { display: "flex", alignItems: "center", gap: tokens.spacingHorizontalXS },
  epss: { fontVariantNumeric: "slashed-zero tabular-nums", color: tokens.colorNeutralForeground3, fontSize: tokens.fontSizeBase200 },
  truncate: { overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" },

  detail: { position: "sticky", top: 0, ...shorthands.padding(tokens.spacingVerticalL, tokens.spacingHorizontalXL), ...shorthands.border("1px", "solid", tokens.colorNeutralStroke2), borderRadius: tokens.borderRadiusLarge, backgroundColor: tokens.colorNeutralBackground1 },
  section: { marginTop: tokens.spacingVerticalL },
  factor: { display: "flex", justifyContent: "space-between", alignItems: "center", ...shorthands.padding(tokens.spacingVerticalXS, "0"), ...shorthands.borderBottom("1px", "solid", tokens.colorNeutralStroke2) },
  factorPts: { fontVariantNumeric: "slashed-zero tabular-nums", fontWeight: tokens.fontWeightSemibold },
  pos: { color: tokens.colorPaletteRedForeground1 },
  neg: { color: tokens.colorPaletteGreenForeground1 },
  evidence: { fontFamily: tokens.fontFamilyMonospace, fontSize: tokens.fontSizeBase200, ...shorthands.padding(tokens.spacingVerticalXS, tokens.spacingHorizontalS), backgroundColor: tokens.colorNeutralBackground3, borderRadius: tokens.borderRadiusSmall, marginBottom: tokens.spacingVerticalXS, wordBreak: "break-all" },
  kv: { display: "grid", gridTemplateColumns: "auto 1fr", columnGap: tokens.spacingHorizontalL, rowGap: tokens.spacingVerticalS, alignItems: "baseline" },
  dim: { color: tokens.colorNeutralForeground3 },
  total: { display: "flex", justifyContent: "space-between", marginTop: tokens.spacingVerticalS, fontWeight: tokens.fontWeightBold },
});

const urgencyBadge = (f: Finding) => {
  const lvl = urgencyLevel(f.risk);
  return <Badge appearance={lvl === "critical" || lvl === "severe" ? "filled" : "outline"}
                color={(lvl === "critical" ? "danger" : lvl === "severe" ? "important" : lvl === "elevated" ? "warning" : "informative") as any}>{urgency(f.risk)}</Badge>;
};

export function Vulnerabilities({ findings, active, onActivate, focus, onEvidence }: {
  focus?: string; onEvidence?: (id: string) => void;
  findings: Finding[]; active: string | null; onActivate: (cve: string | null) => void;
}) {
  const styles = useStyles();
  const sorted = useMemo(() => [...findings].sort(byPriority), [findings]);
  const [facet, setFacet] = useState({ called: false, kev: false, reach: false, loaded: false });
  const visible = useMemo(() => sorted.filter((f) =>
    (!facet.called || f.observed_calls?.length) && (!facet.kev || f.kev) && (!facet.reach || f.reachable === true) && (!facet.loaded || f.loaded)
  ), [sorted, facet]);
  const selCve = focus ?? active;
  const selected = visible.find((f) => (f.finding_id ?? f.cve) === selCve) ?? visible.find(f => f.cve === selCve) ?? visible[0] ?? null;
  const select = (f: Finding) => onActivate(f.finding_id ?? f.cve);

  if (findings.length === 0) {
    return <Body1 className={styles.dim}>No findings to show. Open an analysis report or analyze a capture to begin.</Body1>;
  }

  const reachableN = visible.filter((f) => f.reachable === true).length;

  return (
    <div>
      <div className={styles.toolbar}>
        <Caption1 className={styles.dim}>Filter by</Caption1>
        <ToggleButton size="small" checked={facet.called} onClick={() => setFacet(s => ({ ...s, called: !s.called }))}>Call observed</ToggleButton>
        <ToggleButton size="small" checked={facet.kev} onClick={() => setFacet((s) => ({ ...s, kev: !s.kev }))}>Known-exploited</ToggleButton>
        <ToggleButton size="small" checked={facet.reach} onClick={() => setFacet((s) => ({ ...s, reach: !s.reach }))}>Reachable</ToggleButton>
        <ToggleButton size="small" checked={facet.loaded} onClick={() => setFacet((s) => ({ ...s, loaded: !s.loaded }))}>Loaded</ToggleButton>
      </div>

      <div className={mergeClasses(styles.split)}>
        <div className={styles.list} role="listbox" aria-label="Findings">
          <div className={styles.listHead}><Caption1 className={styles.dim}>{visible.length} of {findings.length} shown · {reachableN} reachable · ranked by deployment priority and risk</Caption1></div>
          {visible.length === 0 && <div style={{ padding: tokens.spacingVerticalL }}><Caption1 className={styles.dim}>No findings match these filters.</Caption1></div>}
          {visible.map((f) => (
            <button key={f.finding_id ?? f.cve + f.distribution} role="option" aria-selected={selected === f}
                    className={mergeClasses(styles.row, selected === f && styles.rowSel)}
                    onClick={() => select(f)}>
              <span className={styles.rowRisk} style={{ color: LEVEL_COLOR[urgencyLevel(f.risk)] }}>{f.risk ?? "?"}</span>
              <div className={styles.rowGrow}>
                <Text weight="semibold" className={styles.truncate} style={{ display: "block" }}>{f.distribution} <Caption1 className={styles.dim}>{f.version}</Caption1></Text>
                <Caption1 className={styles.dim}>{f.priority ?? activityLabel(f)} / {reachLabel(f)}</Caption1>
              </div>
              <div className={styles.rowMeta}>
                {f.kev && <Badge appearance="filled" color="danger" title="Known exploited">KEV</Badge>}
                <span className={styles.epss}>{f.epss == null ? "Unknown" : Math.round(f.epss * 100) + "%"}</span>
              </div>
            </button>
          ))}
        </div>

        {selected && <div className={styles.detail}>{selected.finding_id && onEvidence && <Button onClick={() => onEvidence(selected.finding_id!)}>Trace score to evidence</Button>}
          {detail(selected, styles)}</div>}
      </div>
    </div>
  );
}

function detail(f: Finding, styles: ReturnType<typeof useStyles>) {
  const factors = f.risk_breakdown || SAMPLE.includes(f) ? riskFactors(f) : [];
  return (
    <>
      <div style={{ display: "flex", alignItems: "center", gap: tokens.spacingHorizontalM, flexWrap: "wrap" }}>
        <Title3 block>{f.cve}</Title3>{urgencyBadge(f)}
      </div>
      <Body1 block className={styles.dim}>{f.distribution} version {f.version}{f.ecosystem ? ` · ${f.ecosystem}` : ""}</Body1>

      {f.provenance && (
        <details className={styles.section}>
          <summary>Evidence · {f.assessment} · {f.detection_method} · {f.confidence}/100 confidence</summary>
          <div className={styles.evidence}>{f.finding_id}</div>
          <p>{f.provenance.timestamp} · {f.states?.reachable} · Exploitability unknown</p>
          <p>{f.recommendation}</p>
          <pre style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>{JSON.stringify(f.provenance, null, 2)}</pre>
        </details>
      )}
      {f.priority && <div className={styles.section}>
        <Subtitle2 block>{f.priority}</Subtitle2>
        <Body1 block>{f.priority_reason}</Body1>
        {f.observed_calls?.map(fn => <div className={styles.evidence} key={fn}>{fn}</div>)}
        <Caption1 block>Package attribution: {f.attribution_method?.replaceAll("_", " ") ?? "unknown"}</Caption1>
      </div>}
      {f.risk != null && <Field className={styles.section} label={<InfoLabel info="0-100. The sum of the factors below, clamped to the range.">Runtime risk</InfoLabel>} hint={`${urgency(f.risk)} - ${f.risk} of 100`}>
        <ProgressBar value={f.risk / 100} thickness="large" color={f.risk >= 70 ? "error" : f.risk >= 40 ? "warning" : "success"} />
      </Field>}

      {factors.length > 0 ? <div className={styles.section}>
        <Subtitle2 block>Why this score</Subtitle2>
        {factors.map((fac, i) => (
          <div key={i} className={styles.factor}>
            <InfoLabel info={fac.hint} size="small">{fac.label}</InfoLabel>
            <span className={mergeClasses(styles.factorPts, fac.points < 0 ? styles.neg : styles.pos)}>{fac.points > 0 ? "+" : ""}{fac.points}</span>
          </div>
        ))}
        <div className={styles.total}><span>Total (clamped 0-100)</span><span className={styles.factorPts}>{f.risk ?? "?"}</span></div>
      </div> : <Body1 block>No score breakdown supplied.</Body1>}

      <div className={styles.section}>
        <Subtitle2 block>Reachability</Subtitle2>
        <Body1 block>{reachSentence(f)}</Body1>
        {!f.observed_calls?.length && f.evidence && f.evidence.length > 0 && (
          <div style={{ marginTop: tokens.spacingVerticalS }}>
            <Caption1 className={styles.dim}>Call path to the affected code</Caption1>
            {f.evidence.map((e, i) => <div key={i} className={styles.evidence}>{i + 1}. {e}</div>)}
          </div>
        )}
      </div>

      <div className={styles.section}>
        <Subtitle2 block>Affected code</Subtitle2>
        {f.functions.length === 0
          ? <Body1 block className={styles.dim}>No specific symbol recorded for this component.</Body1>
          : f.functions.map((fn) => <Body1 block key={fn}>“{affectedArea(fn)}” in {componentOf(fn)}</Body1>)}
      </div>

      <Divider className={styles.section} />
      <div className={styles.section}>
        <dl className={styles.kv}>
          <dt><InfoLabel info="Exploitation likelihood in the wild within 30 days (EPSS).">Exploit likelihood</InfoLabel></dt>
          <dd>{f.epss == null ? "Unknown" : Math.round(f.epss * 100) + "%"}</dd>
          <dt><InfoLabel info="On CISA's Known Exploited Vulnerabilities list - observed in real attacks.">Known exploited</InfoLabel></dt>
          <dd>{f.kev ? <Badge appearance="filled" color="danger">Yes - act now</Badge> : <span className={styles.dim}>{f.kev === false ? "Not listed" : "Unknown"}</span>}</dd>
          {f.intelligence && <>
            <dt>Source</dt><dd>{f.intelligence.source}</dd>
            {Object.entries(f.intelligence.epss_by_cve ?? {}).map(([id, p]) =>
              <dd key={id}>EPSS {id} {(100 * p).toFixed(2)}%</dd>)}
            {!!f.intelligence.kev_ids?.length && <dd>KEV {f.intelligence.kev_ids.join(", ")}</dd>}
            {f.intelligence.public_poc_reference && <dd>Possible proof-of-concept reference, unverified</dd>}
            {f.intelligence.advisories.filter(url => /^https?:\/\//i.test(url)).map(url =>
              <dd key={url} style={{ overflowWrap: "anywhere" }}><a href={url} target="_blank" rel="noreferrer">{url}</a></dd>)}
          </>}
          {f.maturity && (<><dt>Exploit maturity</dt><dd>{f.maturity}</dd></>)}
          <dt><InfoLabel info="First release that is no longer affected.">Fixed in</InfoLabel></dt>
          <dd>{f.fixed_version ? <Badge appearance="tint" color="success" icon={<ShieldTask20Regular />}>Upgrade to {f.fixed_version}</Badge> : <span className={styles.dim}>No fix recorded</span>}</dd>
        </dl>
      </div>

      <Button className={styles.section} as="a" appearance="subtle" icon={<Open16Regular />}
        href={`https://osv.dev/vulnerability/${encodeURIComponent(f.cve)}`} target="_blank" rel="noreferrer">
        Open advisory record
      </Button>
    </>
  );
}
