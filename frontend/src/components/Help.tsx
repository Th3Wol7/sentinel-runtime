import {
  makeStyles, tokens, shorthands,
  Card, Accordion, AccordionItem, AccordionHeader, AccordionPanel,
  Title3, Subtitle2, Body1, Caption1, Divider,
} from "@fluentui/react-components";

const useStyles = makeStyles({
  card: { maxWidth: "860px" },
  panel: { ...shorthands.padding("0", tokens.spacingHorizontalM, tokens.spacingVerticalM, tokens.spacingHorizontalXXL) },
  term: { display: "grid", gridTemplateColumns: "180px 1fr", gap: tokens.spacingHorizontalL, ...shorthands.padding(tokens.spacingVerticalS, "0"), ...shorthands.borderBottom("1px", "solid", tokens.colorNeutralStroke2) },
  dim: { color: tokens.colorNeutralForeground3 },
});

const SCREENS: [string, string][] = [
  ["Overview", "Your security posture at a glance: how many vulnerabilities were found, how many are loaded into memory and reachable, how many are known-exploited, and the five highest-risk items. Click any item to jump to its details."],
  ["Vulnerabilities", "Every finding, ranked by runtime risk — not raw severity. Select a row to open the detail panel, which breaks the risk score down factor by factor, shows the call path to the vulnerable code, the affected area, exploit likelihood, known-exploited status, and the version that fixes it."],
  ["Attack graph", "A visual map from the application to each vulnerable function, through its component and vulnerability. Scroll to zoom, drag to pan, select a vulnerability to trace its path, collapse a component to hide its branches, and export the graph."],
  ["Reports", "An executive summary in plain language and a technical list, downloadable as text, CSV, or JSON for sharing or ticketing."],
  ["Fleet", "Sign in to a control plane to see enrolled agents, their health and versions, drill into an agent's latest report, request upgrades, remove agents, and add operators (administrators only)."],
  ["Investigate", "Search indexed evidence — processes, components, vulnerabilities, memory addresses, containers — keep per-case notes, and ask the assistant questions it answers only from the case evidence, with citations."],
];

const TERMS: [string, string][] = [
  ["Loaded", "The component is actually resident in the process's memory — real attack surface — rather than merely installed on disk."],
  ["Reachable", "A call path exists (or was observed at runtime) from the service's entry points to the vulnerable code. Unreachable findings are deprioritised."],
  ["Runtime risk", "A 0–100 score combining severity, whether the code is loaded and reachable, exploit activity, and host exposure. The detail panel shows every contribution."],
  ["EPSS", "Exploit Prediction Scoring System — the probability a vulnerability is exploited in the wild within 30 days."],
  ["CISA KEV", "The Known Exploited Vulnerabilities catalog — flaws observed being used in real attacks. These are urgent."],
  ["Urgency", "A plain word (Critical, Severe, Elevated, Low) derived from the runtime risk score."],
];

export function Help() {
  const styles = useStyles();
  return (
    <Card className={styles.card}>
      <Title3 block>User manual</Title3>
      <Body1 block className={styles.dim} style={{ marginBottom: tokens.spacingVerticalL }}>
        Sentinel Runtime shows which of a running service's dependencies are actually loaded, which are reachable, and which are genuinely exploitable right now — so you fix what matters first.
      </Body1>

      <Subtitle2 block>Screens</Subtitle2>
      <Accordion multiple collapsible defaultOpenItems={["Vulnerabilities"]}>
        {SCREENS.map(([name, desc]) => (
          <AccordionItem key={name} value={name}>
            <AccordionHeader>{name}</AccordionHeader>
            <AccordionPanel><Body1 className={styles.panel}>{desc}</Body1></AccordionPanel>
          </AccordionItem>
        ))}
      </Accordion>

      <Divider style={{ margin: `${tokens.spacingVerticalXL} 0 ${tokens.spacingVerticalL}` }} />
      <Subtitle2 block>Glossary</Subtitle2>
      <div style={{ marginTop: tokens.spacingVerticalM }}>
        {TERMS.map(([t, d]) => (
          <div key={t} className={styles.term}>
            <Body1 style={{ fontWeight: tokens.fontWeightSemibold }}>{t}</Body1>
            <Caption1 className={styles.dim}>{d}</Caption1>
          </div>
        ))}
      </div>
    </Card>
  );
}
