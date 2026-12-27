import {
  makeStyles, tokens, shorthands,
  Card, Accordion, AccordionItem, AccordionHeader, AccordionPanel,
  Title2, Subtitle2, Body1, Caption1, Divider, mergeClasses,
} from "@fluentui/react-components";

const useStyles = makeStyles({
  card: { maxWidth: "900px" },
  panel: { ...shorthands.padding("0", tokens.spacingHorizontalM, tokens.spacingVerticalL, tokens.spacingHorizontalXXL) },
  p: { marginBottom: tokens.spacingVerticalM },
  h: { marginTop: tokens.spacingVerticalM, marginBottom: tokens.spacingVerticalXS },
  li: { marginBottom: tokens.spacingVerticalXS },
  term: { display: "grid", gridTemplateColumns: "170px 1fr", gap: tokens.spacingHorizontalL, ...shorthands.padding(tokens.spacingVerticalS, "0"), ...shorthands.borderBottom("1px", "solid", tokens.colorNeutralStroke2) },
  cli: { fontFamily: tokens.fontFamilyMonospace, fontSize: tokens.fontSizeBase200, backgroundColor: tokens.colorNeutralBackground3, ...shorthands.padding(tokens.spacingVerticalS, tokens.spacingHorizontalM), borderRadius: tokens.borderRadiusSmall, display: "block", whiteSpace: "pre-wrap", marginBottom: tokens.spacingVerticalM },
  factor: { display: "grid", gridTemplateColumns: "1fr auto", ...shorthands.padding(tokens.spacingVerticalXS, "0"), ...shorthands.borderBottom("1px", "solid", tokens.colorNeutralStroke2) },
  pts: { fontVariantNumeric: "slashed-zero tabular-nums", fontWeight: tokens.fontWeightSemibold },
  dim: { color: tokens.colorNeutralForeground3 },
});

const CAPABILITIES: [string, string][] = [
  ["Memory Forensics", "Instead of trusting a package manifest, recover what a process has actually loaded into memory — from a live process (/proc on Linux), an ELF core dump, or a Windows minidump captured natively. This is the ground truth of what code is really present and could be attacked."],
  ["Runtime SBOM", "A bill of materials built from the loaded set, not the installed set. A dependency that is installed but never imported is not attack surface; one that is resident in memory is. The platform separates the two and ranks accordingly."],
  ["Reachability Analysis", "For each vulnerability, determine whether its vulnerable function is reachable from the application's entry points — via a static call graph, and confirmed by runtime traces when available. An unreachable flaw is strongly deprioritised; this is the false positive the platform exists to remove."],
  ["Attack Graphs", "A visual map from the application, through each component and vulnerability, to the specific affected code — with the exploitable path highlighted. It makes the chain of a potential compromise legible at a glance."],
  ["Container Awareness", "Resolve the workload's container and Kubernetes pod to the host process, and fold host exposure (internet-facing, root, privileged container) into the score — because the same flaw matters more on an exposed, privileged container than on an isolated one."],
  ["Exploit Prediction", "Combine EPSS (the predicted probability a flaw is exploited in the wild) with the CISA KEV catalog (flaws seen in real attacks) so prioritisation reflects what is actually being weaponised, not just CVSS severity."],
];

const SCREENS: [string, string][] = [
  ["Home", "The command centre: the six capabilities with live counts, your current posture, the highest-risk items, the runtime context of the analyzed workload, and the three ways to get data in."],
  ["Vulnerabilities", "Every finding ranked by runtime risk. Columns show urgency, the component, runtime status (loaded / reachable), and exploit signal (EPSS % and a KEV flag). Select a row for the full breakdown."],
  ["Attack graph", "Scroll to zoom, drag to pan, select a vulnerability to trace its path, collapse a component to hide its branches, search to highlight nodes, and export the graph as JSON or SVG."],
  ["Timeline", "The reconstructed incident sequence — library loads, network connections, file opens, module injections, privilege escalations. Suspicious events are flagged. Load events exported by the timeline tool."],
  ["Reports", "A plain-language executive summary and a technical list, downloadable as text, CSV, or JSON for sharing or ticketing."],
  ["Fleet", "Sign in to a control plane to see enrolled agents, their health and versions, an agent's latest report, and to request upgrades, remove agents, or add operators (admins only)."],
  ["Investigate", "Search indexed evidence — processes, components, vulnerabilities, memory addresses, containers — keep per-case notes, and ask the assistant questions it answers only from the case evidence, with citations."],
];

const RISK_FACTORS: [string, string][] = [
  ["Severity", "+40 critical · +30 high · +15 medium · +5 low"],
  ["Loaded into memory", "+30"],
  ["Exploitation likelihood (EPSS)", "+0 to +20 (EPSS × 20)"],
  ["Known exploited (CISA KEV)", "+10"],
  ["Reachable from an entry point", "+15 · not reachable −25"],
  ["Internet-exposed host", "+15"],
  ["Runs as root", "+10"],
  ["Privileged container", "+10"],
  ["Business criticality", "+20 critical · +10 high · −10 low"],
];

const TERMS: [string, string][] = [
  ["Loaded", "The component is actually resident in the process's memory — real attack surface — not merely installed on disk."],
  ["Reachable", "A call path exists (or was observed at runtime) from an entry point to the vulnerable code. Unreachable findings are deprioritised."],
  ["Runtime risk", "A 0–100 score combining severity, loaded/reachable state, exploit activity, and host exposure. The detail panel shows every contribution."],
  ["EPSS", "Exploit Prediction Scoring System — the probability a vulnerability is exploited in the wild within 30 days."],
  ["CISA KEV", "The Known Exploited Vulnerabilities catalog — flaws observed being used in real attacks. Treat these as urgent."],
  ["SBOM", "Software Bill of Materials. Here it means the runtime SBOM: the components actually loaded, not just installed."],
  ["Agent", "A lightweight process on a host that reports what it has loaded, plus container and host context, to the control plane."],
];

const FAQ: [string, string][] = [
  ["Do I need API keys or environment variables?", "No. `sentinel-up` generates and reuses local credentials and serves the dashboard same-origin. An AI key is optional and only enables the assistant."],
  ["Does it work offline?", "Yes. Analysis uses a bundled OSV vulnerability feed offline, or live OSV / EPSS / CISA KEV feeds when online."],
  ["Where does acquisition happen?", "On the host, via the CLI tools or an agent. The dashboard consumes the results — open a report, connect agents, or load a timeline."],
  ["Why is a critical CVE ranked below a lesser one?", "Because the lesser one is loaded and reachable on an exposed host while the critical one is not in play. That re-ranking is the whole point."],
];

export function Help() {
  const styles = useStyles();
  return (
    <Card className={styles.card}>
      <Title2 block>User manual</Title2>
      <Body1 block className={mergeClasses(styles.p, styles.dim)}>
        Sentinel Runtime is an incident-response platform that combines memory forensics, a runtime SBOM, reachability
        analysis, attack graphs, container awareness, and exploit prediction — so you can see which of a running
        service's dependencies actually loaded, which are reachable, and which are genuinely exploitable right now, and
        fix what matters first.
      </Body1>

      <Accordion multiple collapsible defaultOpenItems={["cap", "intake"]}>
        <AccordionItem value="cap">
          <AccordionHeader>The six capabilities</AccordionHeader>
          <AccordionPanel>
            <div className={styles.panel}>
              {CAPABILITIES.map(([name, desc]) => (
                <div key={name}><Subtitle2 className={styles.h} block>{name}</Subtitle2><Body1 block className={styles.p}>{desc}</Body1></div>
              ))}
            </div>
          </AccordionPanel>
        </AccordionItem>

        <AccordionItem value="intake">
          <AccordionHeader>Getting your data in</AccordionHeader>
          <AccordionPanel>
            <div className={styles.panel}>
              <Body1 block className={styles.p}>Acquisition runs on the host; the dashboard consumes the results. Three ways in:</Body1>
              <Subtitle2 className={styles.h} block>1 · Open an analysis report</Subtitle2>
              <Body1 block className={styles.p}>Generate a findings file and open it from the Home screen (or the header):</Body1>
              <code className={styles.cli}>sentinel-orchestrate --source ./app --json &gt; findings.json</code>
              <Subtitle2 className={styles.h} block>2 · Connect live agents</Subtitle2>
              <Body1 block className={styles.p}>Run an agent on each host; it reports loaded modules plus container/host context to the control plane, visible under Fleet and searchable under Investigate.</Body1>
              <Subtitle2 className={styles.h} block>3 · Acquire memory directly</Subtitle2>
              <code className={styles.cli}>sentinel-memory-parser 1234 --format agent &gt; target.json   # live PID (Linux)
sentinel-memory-parser --capture-dump proc.dmp               # live capture (Windows)
sentinel-memory-parser --core core.dump --format json        # an ELF core dump</code>
              <Body1 block className={styles.dim}>Offline uses the bundled OSV feed; online uses live OSV · EPSS · CISA KEV. No keys needed to analyze.</Body1>
            </div>
          </AccordionPanel>
        </AccordionItem>

        <AccordionItem value="risk">
          <AccordionHeader>How the risk score works</AccordionHeader>
          <AccordionPanel>
            <div className={styles.panel}>
              <Body1 block className={styles.p}>The runtime risk score is transparent — it's the sum of the factors below, clamped to 0–100. Every finding's detail panel shows exactly which factors applied.</Body1>
              {RISK_FACTORS.map(([name, pts]) => (
                <div key={name} className={styles.factor}><span>{name}</span><span className={styles.pts}>{pts}</span></div>
              ))}
            </div>
          </AccordionPanel>
        </AccordionItem>

        <AccordionItem value="screens">
          <AccordionHeader>The screens</AccordionHeader>
          <AccordionPanel>
            <div className={styles.panel}>
              {SCREENS.map(([name, desc]) => (
                <div key={name}><Subtitle2 className={styles.h} block>{name}</Subtitle2><Body1 block className={styles.p}>{desc}</Body1></div>
              ))}
            </div>
          </AccordionPanel>
        </AccordionItem>

        <AccordionItem value="run">
          <AccordionHeader>Running the platform</AccordionHeader>
          <AccordionPanel>
            <div className={styles.panel}>
              <Body1 block className={styles.p}>One command, no configuration — it generates local credentials, serves this dashboard same-origin, and opens your browser:</Body1>
              <code className={styles.cli}>sentinel-up                 # http://127.0.0.1:8787</code>
              <Body1 block className={styles.dim}>For a cluster, deploy the Helm chart; for a quick stack, use Docker Compose. See the project README.</Body1>
            </div>
          </AccordionPanel>
        </AccordionItem>

        <AccordionItem value="faq">
          <AccordionHeader>FAQ</AccordionHeader>
          <AccordionPanel>
            <div className={styles.panel}>
              {FAQ.map(([q, a]) => (
                <div key={q}><Subtitle2 className={styles.h} block>{q}</Subtitle2><Body1 block className={styles.p}>{a}</Body1></div>
              ))}
            </div>
          </AccordionPanel>
        </AccordionItem>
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
