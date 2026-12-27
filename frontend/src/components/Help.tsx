import {
  makeStyles, tokens, shorthands,
  Card, Accordion, AccordionItem, AccordionHeader, AccordionPanel,
  Title2, Subtitle2, Body1, Caption1, Divider, mergeClasses,
} from "@fluentui/react-components";

const useStyles = makeStyles({
  card: { maxWidth: "900px" },
  panel: { ...shorthands.padding("0", tokens.spacingHorizontalM, tokens.spacingVerticalL, tokens.spacingHorizontalXXL) },
  p: { marginBottom: tokens.spacingVerticalM },
  ol: { margin: 0, paddingLeft: tokens.spacingHorizontalXL, marginBottom: tokens.spacingVerticalM },
  liWrap: { marginBottom: tokens.spacingVerticalS },
  h: { marginTop: tokens.spacingVerticalM, marginBottom: tokens.spacingVerticalXS },
  cli: { fontFamily: tokens.fontFamilyMonospace, fontSize: tokens.fontSizeBase200, backgroundColor: tokens.colorNeutralBackground3, ...shorthands.padding(tokens.spacingVerticalS, tokens.spacingHorizontalM), borderRadius: tokens.borderRadiusSmall, display: "block", whiteSpace: "pre-wrap", marginBottom: tokens.spacingVerticalM },
  factor: { display: "grid", gridTemplateColumns: "1fr auto", ...shorthands.padding(tokens.spacingVerticalXS, "0"), ...shorthands.borderBottom("1px", "solid", tokens.colorNeutralStroke2) },
  pts: { fontVariantNumeric: "slashed-zero tabular-nums", fontWeight: tokens.fontWeightSemibold },
  term: { display: "grid", gridTemplateColumns: "170px 1fr", gap: tokens.spacingHorizontalL, ...shorthands.padding(tokens.spacingVerticalS, "0"), ...shorthands.borderBottom("1px", "solid", tokens.colorNeutralStroke2) },
  dim: { color: tokens.colorNeutralForeground3 },
});

type Task = { id: string; title: string; intro?: string; steps: string[]; cli?: string; outro?: string };

const TASKS: Task[] = [
  {
    id: "run", title: "Start here — run the platform",
    intro: "One command, no configuration. It generates local credentials, serves this dashboard, and opens your browser.",
    cli: "scripts/bundle-dashboard.sh                 # build the UI into the package\npip install ./backend/control-plane ./backend/agent\nsentinel-up                                 # http://127.0.0.1:8787",
    steps: [
      "Run the commands above. `sentinel-up` prints the URL and a generated admin username/password.",
      "Open the URL. Everything is served from one local port — no address to type, no environment variables.",
      "To manage agents or analyze captures on the server, go to Fleet and sign in with the printed credentials.",
    ],
    outro: "For a cluster, deploy the Helm chart; for a quick stack, use Docker Compose (see the project README).",
  },
  {
    id: "analyze", title: "Analyze a memory capture",
    intro: "Turn a capture into findings without leaving the dashboard. The server recovers the runtime SBOM and correlates it against the vulnerability feed.",
    steps: [
      "Sign in on the Fleet screen (captures are analyzed on the server).",
      "On the Home screen, under “Get your data in”, click “Analyze a capture…”.",
      "Choose your artifact: a core dump, a Windows minidump (.dmp), a /proc maps file, or a captured module snapshot (JSON).",
      "The platform parses it, lists the loaded dependencies it recovered, flags the known-vulnerable ones, and opens the Vulnerabilities screen.",
      "Select any finding to see its risk breakdown, affected code, and the version that fixes it.",
    ],
    outro: "No findings doesn't mean nothing was recovered — it means none of the loaded packages matched a known vulnerability in the feed.",
  },
  {
    id: "acquire", title: "Acquire memory from a host",
    intro: "Acquisition runs where the workload runs, using the CLI. Each command produces an artifact you then analyze (above) or pipe straight in.",
    cli: "# Linux: a live process\nsentinel-memory-parser 1234 --format json > capture.json\n\n# Windows: capture a live process natively\nsentinel-memory-parser --capture-dump proc.dmp\n\n# From a core dump (crashed or snapshotted process)\nsentinel-memory-parser --core core.dump --format json > capture.json",
    steps: [
      "Run the appropriate command on the target host.",
      "Upload the resulting file with “Analyze a capture”, or copy it to where the dashboard can reach it.",
    ],
  },
  {
    id: "agent", title: "Connect a live agent",
    intro: "Agents continuously report what each host has loaded, with container and host context — no manual capture needed.",
    cli: "sentinel-agent enroll --server http://<control-plane>:8787 --token <enroll-token>\nsentinel-agent run        # heartbeat + periodic scan",
    steps: [
      "Install the agent on the host and enroll it with the control plane's enroll token.",
      "Start it; it heartbeats and uploads scans on an interval.",
      "Watch it appear under Fleet with its health and version; its loaded modules become searchable under Investigate.",
    ],
  },
  {
    id: "investigate", title: "Investigate an incident",
    steps: [
      "Sign in, then open the Investigate screen.",
      "Search the evidence — filter by processes, components, vulnerabilities, memory addresses, or containers.",
      "Name a case and add notes as you go; save the case to bookmark it.",
      "Ask the assistant a question — it answers only from this case's evidence, with citations, and says so when the evidence is insufficient.",
      "Open the Timeline to see the reconstructed sequence of events, with suspicious ones (injections, privilege escalations) flagged.",
    ],
  },
  {
    id: "report", title: "Triage and report",
    steps: [
      "On Home, read the posture and the “Fix these first” list — items are ranked by exploitability now, not raw severity.",
      "In Vulnerabilities, the Exploit column shows EPSS likelihood and a KEV flag; sort your attention by the Risk column.",
      "Open Reports for a plain-language executive summary or a technical list, and download it as text, CSV, or JSON for a ticket.",
    ],
  },
];

const RISK_FACTORS: [string, string][] = [
  ["Severity", "+40 critical · +30 high · +15 medium · +5 low"],
  ["Loaded into memory", "+30"],
  ["Exploitation likelihood (EPSS)", "+0 to +20"],
  ["Known exploited (CISA KEV)", "+10"],
  ["Reachable from an entry point", "+15 · not reachable −25"],
  ["Internet-exposed host", "+15"],
  ["Runs as root", "+10"],
  ["Privileged container", "+10"],
  ["Business criticality", "+20 critical · +10 high · −10 low"],
];

const CAPABILITIES: [string, string][] = [
  ["Memory Forensics", "Recover what a process has actually loaded — from live /proc, an ELF core, or a Windows minidump — rather than trusting a manifest."],
  ["Runtime SBOM", "A bill of materials from the loaded set, not the installed set: a dependency resident in memory is attack surface; one merely installed is not."],
  ["Reachability Analysis", "Whether a vulnerability's function is reachable from an entry point — via a static call graph and runtime traces. Unreachable flaws are deprioritised."],
  ["Attack Graphs", "A visual map from the application through each component and vulnerability to the affected code, with the exploitable path highlighted."],
  ["Container Awareness", "Resolve the workload's container and pod, and fold host exposure (internet-facing, root, privileged) into the score."],
  ["Exploit Prediction", "EPSS likelihood plus the CISA KEV catalog, so prioritisation reflects what is actually being weaponised, not just CVSS."],
];

const TERMS: [string, string][] = [
  ["Loaded", "Actually resident in the process's memory — real attack surface — not merely installed on disk."],
  ["Reachable", "A call path exists (or was observed) from an entry point to the vulnerable code."],
  ["Runtime risk", "A 0–100 score combining severity, loaded/reachable state, exploit activity, and host exposure."],
  ["EPSS", "The predicted probability a vulnerability is exploited in the wild within 30 days."],
  ["CISA KEV", "The Known Exploited Vulnerabilities catalog — flaws seen in real attacks. Treat as urgent."],
  ["Capture", "A memory artifact from a host: a /proc maps file, an ELF core dump, a Windows minidump, or a module snapshot."],
];

export function Help() {
  const styles = useStyles();
  return (
    <Card className={styles.card}>
      <Title2 block>User manual</Title2>
      <Body1 block className={mergeClasses(styles.p, styles.dim)}>
        Sentinel Runtime is an incident-response platform. This manual is task-based: each section tells you how to do
        one thing. Start with “Run the platform”, then “Analyze a memory capture”.
      </Body1>

      <Accordion multiple collapsible defaultOpenItems={["run", "analyze"]}>
        {TASKS.map((t) => (
          <AccordionItem key={t.id} value={t.id}>
            <AccordionHeader>{t.title}</AccordionHeader>
            <AccordionPanel>
              <div className={styles.panel}>
                {t.intro && <Body1 block className={styles.p}>{t.intro}</Body1>}
                {t.cli && <code className={styles.cli}>{t.cli}</code>}
                <ol className={styles.ol}>
                  {t.steps.map((s, i) => <li key={i} className={styles.liWrap}><Body1>{s}</Body1></li>)}
                </ol>
                {t.outro && <Caption1 className={styles.dim}>{t.outro}</Caption1>}
              </div>
            </AccordionPanel>
          </AccordionItem>
        ))}

        <AccordionItem value="risk">
          <AccordionHeader>How to read a finding — the risk model</AccordionHeader>
          <AccordionPanel>
            <div className={styles.panel}>
              <Body1 block className={styles.p}>Runtime risk is transparent: the sum of the factors below, clamped to 0–100. Every finding's detail panel shows exactly which applied, so you can see why one item outranks another.</Body1>
              {RISK_FACTORS.map(([name, pts]) => (
                <div key={name} className={styles.factor}><span>{name}</span><span className={styles.pts}>{pts}</span></div>
              ))}
            </div>
          </AccordionPanel>
        </AccordionItem>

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
