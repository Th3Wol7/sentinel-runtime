import { useEffect, useState } from "react";
import {
  makeStyles, tokens, shorthands,
  Table, TableBody, TableRow, TableCell, TableHeader, TableHeaderCell, TableCellLayout,
  Badge, Text, Title3, Subtitle2, Body1, Caption1, Divider, Button, InfoLabel,
  OverlayDrawer, DrawerHeader, DrawerHeaderTitle, DrawerBody, ProgressBar, Field, mergeClasses,
} from "@fluentui/react-components";
import { Dismiss24Regular, ShieldTask20Regular, Open16Regular } from "@fluentui/react-icons";
import {
  Finding, urgency, urgencyLevel, activityLabel, reachLabel, reachSentence,
  severityWord, affectedArea, componentOf, riskFactors,
} from "../data";

const LEVEL_COLOR: Record<string, string> = {
  critical: tokens.colorPaletteRedForeground1,
  severe: tokens.colorPaletteDarkOrangeForeground1,
  elevated: tokens.colorPaletteYellowForeground2,
  low: tokens.colorNeutralForeground3,
};

const useStyles = makeStyles({
  riskCell: { fontWeight: tokens.fontWeightSemibold, fontVariantNumeric: "slashed-zero tabular-nums" },
  exploit: { display: "flex", alignItems: "center", gap: tokens.spacingHorizontalXS },
  epss: { fontVariantNumeric: "slashed-zero tabular-nums", color: tokens.colorNeutralForeground2 },
  rowClickable: { cursor: "pointer" },
  drawer: { width: "440px", maxWidth: "92vw" },
  section: { marginTop: tokens.spacingVerticalL },
  factor: {
    display: "flex", justifyContent: "space-between", alignItems: "center",
    ...shorthands.padding(tokens.spacingVerticalXS, "0"),
    ...shorthands.borderBottom("1px", "solid", tokens.colorNeutralStroke2),
  },
  factorPts: { fontVariantNumeric: "slashed-zero tabular-nums", fontWeight: tokens.fontWeightSemibold },
  pos: { color: tokens.colorPaletteRedForeground1 },
  neg: { color: tokens.colorPaletteGreenForeground1 },
  evidence: {
    fontFamily: tokens.fontFamilyMonospace, fontSize: tokens.fontSizeBase200,
    ...shorthands.padding(tokens.spacingVerticalXS, tokens.spacingHorizontalS),
    backgroundColor: tokens.colorNeutralBackground3, borderRadius: tokens.borderRadiusSmall,
    marginBottom: tokens.spacingVerticalXS, wordBreak: "break-all",
  },
  kv: { display: "grid", gridTemplateColumns: "auto 1fr", columnGap: tokens.spacingHorizontalL, rowGap: tokens.spacingVerticalS, alignItems: "baseline" },
  dim: { color: tokens.colorNeutralForeground3 },
  total: { display: "flex", justifyContent: "space-between", marginTop: tokens.spacingVerticalS, fontWeight: tokens.fontWeightBold },
});

function severityBadge(f: Finding) {
  const lvl = urgencyLevel(f.risk);
  const appearance = lvl === "critical" || lvl === "severe" ? "filled" : "outline";
  const color = lvl === "critical" ? "danger" : lvl === "severe" ? "important" : lvl === "elevated" ? "warning" : "informative";
  return <Badge appearance={appearance as any} color={color as any}>{urgency(f.risk)}</Badge>;
}

export function Vulnerabilities({ findings, active, onActivate }: {
  findings: Finding[]; active: string | null; onActivate: (cve: string | null) => void;
}) {
  const styles = useStyles();
  const [openCve, setOpenCve] = useState<string | null>(null);
  const selected = findings.find((f) => f.cve === openCve) || null;

  // Deep-link from the Overview: when a CVE is activated elsewhere, open its drawer.
  useEffect(() => { if (active) setOpenCve(active); }, [active]);

  const open = (cve: string) => { setOpenCve(cve); onActivate(cve); };

  if (findings.length === 0) {
    return <Body1 className={styles.dim}>No findings to show. Open an analysis report to begin.</Body1>;
  }

  return (
    <>
      <Table aria-label="Detected vulnerabilities" size="medium">
        <TableHeader>
          <TableRow>
            <TableHeaderCell>
              <InfoLabel info="How urgent this is right now, combining severity, whether it is loaded and reachable, exploit activity and host exposure.">Urgency</InfoLabel>
            </TableHeaderCell>
            <TableHeaderCell>Component</TableHeaderCell>
            <TableHeaderCell>
              <InfoLabel info="Whether the vulnerable code is actually resident in memory and whether it can be reached during normal operation.">Runtime status</InfoLabel>
            </TableHeaderCell>
            <TableHeaderCell>
              <InfoLabel info="Exploit prediction: EPSS likelihood of exploitation in the wild, and whether it is on CISA's Known Exploited list.">Exploit</InfoLabel>
            </TableHeaderCell>
            <TableHeaderCell>
              <InfoLabel info="Runtime risk score 0–100. Click a row to see exactly how it is built up.">Risk</InfoLabel>
            </TableHeaderCell>
          </TableRow>
        </TableHeader>
        <TableBody>
          {findings.map((f) => (
            <TableRow
              key={f.cve + f.distribution}
              className={styles.rowClickable}
              appearance={active === f.cve ? "brand" : "none"}
              onClick={() => open(f.cve)}
              tabIndex={0}
              onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && open(f.cve)}
            >
              <TableCell>{severityBadge(f)}</TableCell>
              <TableCell>
                <TableCellLayout description={`version ${f.version}`}>
                  <Text weight="semibold">{f.distribution}</Text>
                </TableCellLayout>
              </TableCell>
              <TableCell>
                <TableCellLayout description={reachLabel(f)}>{activityLabel(f)}</TableCellLayout>
              </TableCell>
              <TableCell>
                <div className={styles.exploit}>
                  {f.kev && <Badge appearance="filled" color="danger" title="On CISA's Known Exploited Vulnerabilities list">KEV</Badge>}
                  <span className={styles.epss} title="EPSS: predicted probability of exploitation in the wild">{Math.round((f.epss ?? 0) * 100)}%</span>
                </div>
              </TableCell>
              <TableCell>
                <span className={styles.riskCell} style={{ color: LEVEL_COLOR[urgencyLevel(f.risk)] }}>{f.risk}</span>
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>

      <OverlayDrawer position="end" open={!!selected} onOpenChange={(_, s) => { if (!s.open) setOpenCve(null); }} className={styles.drawer}>
        <DrawerHeader>
          <DrawerHeaderTitle action={<Button appearance="subtle" icon={<Dismiss24Regular />} aria-label="Close" onClick={() => setOpenCve(null)} />}>
            {selected && severityWord(selected.severity)} severity vulnerability
          </DrawerHeaderTitle>
        </DrawerHeader>
        {selected && <DrawerBody>{detail(selected, styles)}</DrawerBody>}
      </OverlayDrawer>
    </>
  );
}

function detail(f: Finding, styles: ReturnType<typeof useStyles>) {
  const factors = riskFactors(f);
  return (
    <>
      <Title3 block>{f.cve}</Title3>
      <Body1 block className={styles.dim}>{f.distribution} version {f.version}{f.ecosystem ? ` · ${f.ecosystem}` : ""}</Body1>

      <Field className={styles.section} label={<InfoLabel info="0–100. The sum of the factors below, clamped to the range.">Runtime risk</InfoLabel>} hint={`${urgency(f.risk)} — ${f.risk} of 100`}>
        <ProgressBar value={f.risk / 100} thickness="large" color={f.risk >= 70 ? "error" : f.risk >= 40 ? "warning" : "success"} />
      </Field>

      <div className={styles.section}>
        <Subtitle2 block>Why this score</Subtitle2>
        {factors.map((fac, i) => (
          <div key={i} className={styles.factor}>
            <InfoLabel info={fac.hint} size="small">{fac.label}</InfoLabel>
            <span className={mergeClasses(styles.factorPts, fac.points < 0 ? styles.neg : styles.pos)}>
              {fac.points > 0 ? "+" : ""}{fac.points}
            </span>
          </div>
        ))}
        <div className={styles.total}><span>Total (clamped 0–100)</span><span className={styles.factorPts}>{f.risk}</span></div>
      </div>

      <div className={styles.section}>
        <Subtitle2 block>Reachability</Subtitle2>
        <Body1 block>{reachSentence(f)}</Body1>
        {f.evidence && f.evidence.length > 0 && (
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
          : f.functions.map((fn) => (
              <Body1 block key={fn}>“{affectedArea(fn)}” in {componentOf(fn)}</Body1>
            ))}
      </div>

      <Divider className={styles.section} />
      <div className={styles.section}>
        <dl className={styles.kv}>
          <dt><InfoLabel info="Exploitation likelihood in the wild within 30 days (EPSS).">Exploit likelihood</InfoLabel></dt>
          <dd>{Math.round((f.epss ?? 0) * 100)}%</dd>
          <dt><InfoLabel info="On CISA's Known Exploited Vulnerabilities list — observed in real attacks.">Known exploited</InfoLabel></dt>
          <dd>{f.kev ? <Badge appearance="filled" color="danger">Yes — act now</Badge> : <span className={styles.dim}>Not listed</span>}</dd>
          {f.maturity && (<><dt>Exploit maturity</dt><dd>{f.maturity}</dd></>)}
          <dt><InfoLabel info="First release that is no longer affected.">Fixed in</InfoLabel></dt>
          <dd>{f.fixed_version ? <Badge appearance="tint" color="success" icon={<ShieldTask20Regular />}>Upgrade to {f.fixed_version}</Badge> : <span className={styles.dim}>No fix recorded</span>}</dd>
        </dl>
      </div>

      <Button className={styles.section} as="a" appearance="subtle" icon={<Open16Regular />}
        href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(f.cve)}`} target="_blank" rel="noreferrer">
        Open advisory record
      </Button>
    </>
  );
}
