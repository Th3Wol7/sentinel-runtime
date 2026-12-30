import { useState } from "react";
import {
  makeStyles, tokens, shorthands,
  Card, TabList, Tab, Button, Title3, Subtitle2, Body1, Caption1, mergeClasses,
  Dialog, DialogSurface, DialogBody, DialogTitle, DialogContent, DialogActions, DialogTrigger,
} from "@fluentui/react-components";
import { Open16Regular } from "@fluentui/react-icons";

const useStyles = makeStyles({
  module: { display: "grid", gridTemplateColumns: "200px minmax(0, 1fr)", gap: tokens.spacingHorizontalXL, alignItems: "start", marginTop: tokens.spacingVerticalL },
  nav: { position: "sticky", top: 0 },
  pane: { maxWidth: "760px" },
  p: { marginBottom: tokens.spacingVerticalM },
  h: { marginTop: tokens.spacingVerticalL, marginBottom: tokens.spacingVerticalXS },
  cli: { fontFamily: tokens.fontFamilyMonospace, fontSize: tokens.fontSizeBase200, backgroundColor: tokens.colorNeutralBackground3, ...shorthands.padding(tokens.spacingVerticalS, tokens.spacingHorizontalM), borderRadius: tokens.borderRadiusSmall, display: "block", whiteSpace: "pre-wrap", marginBottom: tokens.spacingVerticalM },
  taskCard: { display: "flex", justifyContent: "space-between", alignItems: "center", ...shorthands.padding(tokens.spacingVerticalM, "0"), ...shorthands.borderBottom("1px", "solid", tokens.colorNeutralStroke2) },
  ol: { margin: 0, paddingLeft: tokens.spacingHorizontalXL },
  li: { marginBottom: tokens.spacingVerticalS },
  factor: { display: "grid", gridTemplateColumns: "1fr auto", ...shorthands.padding(tokens.spacingVerticalXS, "0"), ...shorthands.borderBottom("1px", "solid", tokens.colorNeutralStroke2) },
  pts: { fontVariantNumeric: "slashed-zero tabular-nums", fontWeight: tokens.fontWeightSemibold },
  term: { display: "grid", gridTemplateColumns: "160px 1fr", gap: tokens.spacingHorizontalL, ...shorthands.padding(tokens.spacingVerticalS, "0"), ...shorthands.borderBottom("1px", "solid", tokens.colorNeutralStroke2) },
  dim: { color: tokens.colorNeutralForeground3 },
});

type Task = { title: string; intro?: string; cli?: string; steps: string[]; outro?: string };
const TASKS: Task[] = [
  { title: "Scan this computer",
    steps: ["In Running apps choose Scan this computer. Supported names and versions go to NVD or OSV. Public peer addresses are compared locally.",
      "Review the five-minute sample, expand priority rows and check feed coverage. Save the JSON before starting another scan.",
      "Check the publisher, backups and service downtime. Run the suggested command in the repository terminal to review managed updates. Restart and scan again."] },
  { title: "Inspect a running application", cli: "python start.py",
    steps: ["Use the launched tab. Search Running apps by name or PID and check the start time.",
      "Review TCP peers and listeners. Optionally enable DROP for local network matching or load an exact IP list.",
      "Choose Capture libraries. Save the capture or open its runtime SBOM. Check the publisher before acting on a match."] },
  { title: "Review HTTP requests",
    steps: ["Export a sanitized HAR from your own network tools.",
      "Open This computer, then HTTP requests. Select the file and review destinations, request types and reported sizes.",
      "Filter for cleartext HTTP and field indicators. Verify sensitive fields in the app. The log cannot prove delivery or process identity.",
      "Clear the summary and protect your original file."] },
  { title: "Find software and review updates",
    steps: ["On Windows, open Installed apps. Select a version to see its registrations. Use Show frameworks and resources to include components or Raw registrations to list each record.",
      "Choose Scan all for a fresh check of every product version. Running apps appear first. Filter to Update or Review and expand a result for evidence.",
      "Live NVD checks send product names, versions or identifiers externally. Unchecked means there is no verdict. Remove an affected app only if you can retire or replace it.",
      "Running indicates a process match at the last refresh. Expand the process for its start time and match method. A missing badge is inconclusive.",
      "Use Folder or drive for file metadata. Stop early if needed and check the skipped count.",
      "Review names before submitting packages to OSV. For Windows products, find and confirm the matching NVD catalog entry.",
      "Read the publisher’s guidance. A registration does not establish execution and an empty lookup does not establish safety."] },
  { title: "Capture a package outside Python",
    cli: "sentinel run --esm --out node-run server.mjs",
    steps: ["Use Node 22.15+ or 24+ for ES module capture. Use --node for the CommonJS cache, --ruby for RubyGems or --php for Composer.",
      "For Java, attach the JDK 17 inventory agent as described in the operations guide.",
      "For npm or identified Maven artifacts, approve the package names and versions before running sentinel-sync. Analyze capture.json with the exported feed.",
      "Run sentinel verify on the resulting directory. Loaded files do not establish function execution."] },
  { title: "Check a queued analysis",
    steps: ["Check GET /v1/queue as an administrator. Review the oldest queued job, stale worker pulses and expired leases.",
      "For a failed job, check the original receipt, feed and worker logs. The owner can retry with POST /v1/jobs/<id>/retry. Production requires an administrator.",
      "For an updated feed submit a new job. Check the report artifact hash before exporting."] },
  { title: "Analyze a memory capture", intro: "Turn a capture into findings without leaving the dashboard.",
    steps: ["Sign in on the Fleet screen.", "On Runtime overview, choose Analyze a capture.", "Pick a core dump, Windows minidump, /proc maps, or a module snapshot.", "Add a CycloneDX or SPDX 2.3 Python build for comparison or source for static paths. Enable OSV for live advisories.", "Open Runtime SBOM for all components and Vulnerabilities for advisory matches."] },
  { title: "Acquire memory from a host", intro: "Acquisition runs on the host via the CLI; each command produces an artifact you then analyze.",
    cli: "sentinel-memory-parser 1234 --format json > capture.json      # live PID (Linux)\nsentinel-memory-parser --capture-dump proc.dmp                # live capture (Windows)\nsentinel-memory-parser --core core.dump --format json         # a core dump",
    steps: ["Run the right command on the target host.", "Upload the result with Analyze a capture."] },
  { title: "Enroll a live agent", intro: "Agents send heartbeats. Configure --artifact or --workload-dir to relay captures from cooperating workloads.",
    steps: ["On Fleet, click Enroll agent (admin).", "Copy the generated command (Host CLI or Docker) and run it on the host.", "Watch the wizard confirm when the agent checks in; it appears under Fleet and is searchable under Investigate."] },
  { title: "Investigate an incident", intro: "Search evidence, keep case notes, and ask the grounded assistant.",
    steps: ["Open Investigate and search processes, components, vulnerabilities, memory addresses, or containers.", "Name a case and add notes; save it to bookmark.", "Ask the assistant - it answers only from the case evidence, with citations.", "Open the Timeline for the reconstructed sequence of events."] },
  { title: "Triage and report", intro: "Review observed calls, priority and score before exporting.",
    steps: ["Check deployment priorities on Runtime overview.", "In Vulnerabilities, select a finding for its full risk breakdown.", "Open Reports for text, CSV and JSON. Saved inventories also support validated CycloneDX 1.6 JSON."] },
];

// [capability, what it does, where in the UI you use it]
const CAPABILITIES: [string, string, string][] = [
  ["Memory Forensics", "Recover what a process actually loaded - live /proc, an ELF core, or a Windows minidump - not a manifest. Flags injected code, RWX pages and reflective loads, and fuses a compromise verdict.", "Forensics -> Memory Forensics. Analyze a capture, then read the anomalies, IOC/signature hits and the verdict chain."],
  ["Runtime SBOM", "Distributions, unresolved modules and native libraries, including those without advisory matches.", "Overview -> Runtime SBOM. Expand a component to inspect evidence and any advisory matches."],
  ["Reachability Analysis", "Whether a vulnerability's function is reachable from an entry point - static call graph plus runtime traces.", "Risk -> Reachability. Check for observed calls."],
  ["Runtime Graph", "Explore inventory and process relationships, including components without findings.", "Infrastructure -> Runtime Graph. Select a relationship to inspect evidence or open Finding paths for the diagram."],
  ["Container Awareness", "Resolve the container and pod, and fold host exposure into the score.", "Infrastructure -> Container Awareness; the host context also shows on Home."],
  ["Exploit Prediction", "Review supplied EPSS and KEV signals.", "Risk -> Exploit Prediction, when present in the feed."],
];
const RISK_FACTORS: [string, string][] = [
  ["Severity", "+40 critical · +30 high · +15 medium · +5 low"], ["Loaded into memory", "+30"],
  ["Exploitation likelihood (EPSS)", "+0 to +20"], ["Known exploited (CISA KEV)", "+10"],
  ["Reachable from an entry point", "+15 · not reachable -25"], ["Internet-exposed host", "+15"],
  ["Runs as root", "+10"], ["Privileged container", "+10"], ["Business criticality", "+20 critical · +10 high · -10 low"],
];
const FAQ: [string, string][] = [
  ["Do I need API keys or env vars?", "The launcher creates local credentials. This computer uses a temporary browser key. No API key is required for the local checks."],
  ["Does it work offline?", "First setup needs internet access. Local inventory and HAR review work offline after setup. Network lists, NVD and OSV require connectivity. Offline analysis defaults to sample rules. Live analysis sends packages and versions to OSV, sends CVE IDs to FIRST and checks CISA KEV."],
  ["Why is a critical CVE ranked below a lesser one?", "Because the lesser one is loaded and reachable on an exposed host while the critical one is not in play. That re-ranking is the point."],
];
const TERMS: [string, string][] = [
  ["Loaded", "Resident in the process's memory - real attack surface."],
  ["Reachable", "A path exists from an entry point to the vulnerable code."],
  ["Runtime risk", "A 0-100 score; the detail panel shows every contribution."],
  ["EPSS", "Predicted probability of exploitation in the wild within 30 days."],
  ["CISA KEV", "Flaws seen in real attacks - urgent."],
  ["Capture", "A /proc maps file, ELF core, Windows minidump, or module snapshot."],
];

const SECTIONS: [string, string][] = [
  ["overview", "Overview"], ["start", "Get started"], ["signin", "Sign in & credentials"], ["tasks", "How-to tasks"],
  ["capabilities", "Capabilities"], ["integration", "AI integration"], ["risk", "Risk model"], ["faq", "FAQ"], ["glossary", "Glossary"],
];

export function Help() {
  const styles = useStyles();
  const [section, setSection] = useState("overview");

  return (
    <div>
      <Caption1 className={styles.dim}>A task-based guide to the platform. Pick a section.</Caption1>
      <div className={styles.module}>
        <TabList className={styles.nav} vertical selectedValue={section} onTabSelect={(_, d) => setSection(d.value as string)}>
          {SECTIONS.map(([id, label]) => <Tab key={id} value={id}>{label}</Tab>)}
        </TabList>

        <div className={styles.pane}>
          {section === "overview" && (
            <Card>
              <Title3 block>What Sentinel Runtime is</Title3>
              <Body1 block className={mergeClasses(styles.p, styles.dim)} style={{ marginTop: tokens.spacingVerticalM }}>
                Sentinel compares a build SBOM with observed runtime dependencies. Expand a package to inspect its files,
                dynamic imports and advisory matches. A call to a listed function raises priority. The trace alone cannot
                establish exploitability or rule out activity outside the capture.
              </Body1>
              <Body1 block className={styles.dim}>Start with “Get started”, then “How-to tasks”.</Body1>
            </Card>
          )}

          {section === "start" && (
            <Card>
              <Title3 block>Run the platform</Title3>
              <Body1 block className={styles.p} style={{ marginTop: tokens.spacingVerticalM }}>Double-click Start Sentinel.cmd on Windows or run this command at the repository root. Use Python 3.10 or newer with Tk and Node.js 22.14 or newer with npm. The first setup downloads dependencies. Use the tab that opens for This computer.</Body1>
                <code className={styles.cli}>python start.py</code>
              <Body1 block className={styles.dim}>For a cluster, deploy the Helm chart; for a quick stack, Docker Compose.</Body1>
            </Card>
          )}

          {section === "signin" && (
            <Card>
              <Title3 block>Sign in & credentials</Title3>
              <Body1 block className={styles.p} style={{ marginTop: tokens.spacingVerticalM }}>
                The launcher creates an operator account for Fleet and Administration on first start.
              </Body1>
              <Subtitle2 className={styles.h} block>Your first login</Subtitle2>
              <Body1 block className={styles.p}>
                Use <strong>admin</strong> and the initial password printed in the launcher terminal.
                The launcher stores the initial credentials in <code>~/.sentinel/local/config.json</code>.
                Direct <code>sentinel-up</code> uses <code>sentinel-data/config.json</code> by default.
                Check the terminal for your actual state directory. Keep this file private.
              </Body1>
              <Subtitle2 className={styles.h} block>Change or reset it</Subtitle2>
              <ol className={styles.ol}>
                <li className={styles.li}><Body1>From the app: <strong>Administration -&gt; Operators</strong> to reset the password, add teammates (viewer or admin), or remove accounts.</Body1></li>
                <li className={styles.li}><Body1>If you change the password, use the updated password. Deleting the configuration file does not reset an existing database account.</Body1></li>
                <li className={styles.li}><Body1>Docker / Compose: set <code>SENTINEL_ADMIN_PASSWORD</code> before the first start.</Body1></li>
              </ol>
              <Subtitle2 className={styles.h} block>Teammates & automation</Subtitle2>
              <Body1 block className={styles.p}>
                Admins add operators under Administration; scripts and CI use long-lived <strong>API keys</strong> (Administration -&gt; API keys),
                shown once on creation. Protect your own account with <strong>two-factor</strong> under Administration -&gt; Two-factor.
              </Body1>
            </Card>
          )}

          {section === "tasks" && (
            <Card>
              <Title3 block>How-to tasks</Title3>
              <Caption1 className={styles.dim}>Open any task for step-by-step instructions.</Caption1>
              <div style={{ marginTop: tokens.spacingVerticalM }}>
                {TASKS.map((t) => (
                  <div key={t.title} className={styles.taskCard}>
                    <div><Body1 style={{ fontWeight: tokens.fontWeightSemibold }}>{t.title}</Body1><div><Caption1 className={styles.dim}>{t.intro}</Caption1></div></div>
                    <TaskModal task={t} />
                  </div>
                ))}
              </div>
            </Card>
          )}

          {section === "capabilities" && (
            <Card>
              <Title3 block>The six capabilities</Title3>
              <Caption1 className={styles.dim}>What each does and where to use it in this dashboard.</Caption1>
              {CAPABILITIES.map(([name, desc, where]) => (
                <div key={name}>
                  <Subtitle2 className={styles.h} block>{name}</Subtitle2>
                  <Body1 block className={styles.p}>{desc}</Body1>
                  <Caption1 block className={styles.dim} style={{ marginBottom: tokens.spacingVerticalM }}><strong>In the UI:</strong> {where}</Caption1>
                </div>
              ))}
            </Card>
          )}

          {section === "integration" && (
            <Card>
              <Title3 block>Use Sentinel as an AI skill</Title3>
              <Body1 block className={styles.p} style={{ marginTop: tokens.spacingVerticalM }}>
                Sentinel ships an <strong>MCP server</strong> (<code>sentinel-mcp</code>) that exposes its analysis as tools any
                MCP-capable AI client can call - <code>analyze_runtime_risk</code> (rank a workload's vulnerabilities) and
                <code> generate_report</code>. MCP is a vendor-neutral standard, so one server works across Claude, OpenAI
                Codex / ChatGPT, Google Antigravity, and other MCP clients.
              </Body1>
              <Subtitle2 className={styles.h} block>Install the server</Subtitle2>
              <code className={styles.cli}>pip install ./backend/agent ./backend/reachability \
            ./backend/orchestrator ./backend/reporting ./backend/mcp-server
sentinel-mcp            # your AI client launches this for you</code>
              <Subtitle2 className={styles.h} block>Add it to a client</Subtitle2>
              <ol className={styles.ol}>
                <li className={styles.li}><Body1><strong>Claude Code:</strong> <code>/plugin marketplace add Th3Wol7/sentinel-runtime</code> then <code>/plugin install sentinel-runtime@th3wol7</code>.</Body1></li>
                <li className={styles.li}><Body1><strong>Claude Desktop / Antigravity / other MCP clients:</strong> add the server block from <code>plugin/mcp.json</code>.</Body1></li>
                <li className={styles.li}><Body1><strong>OpenAI Codex CLI:</strong> append <code>plugin/openai/codex-config.toml</code> to <code>~/.codex/config.toml</code>.</Body1></li>
                <li className={styles.li}><Body1><strong>ChatGPT connectors:</strong> expose <code>sentinel-mcp</code> over a remote endpoint, then add it as a connector.</Body1></li>
              </ol>
              <Body1 block className={styles.dim}>Full install and marketplace-submission guide: <code>plugin/README.md</code> in the repository.</Body1>
            </Card>
          )}

          {section === "risk" && (
            <Card>
              <Title3 block>How the risk score works</Title3>
              <Body1 block className={styles.p} style={{ marginTop: tokens.spacingVerticalM }}>Runtime risk is transparent - the sum of the factors below, clamped to 0-100. Every finding's detail panel shows which applied.</Body1>
              {RISK_FACTORS.map(([name, pts]) => <div key={name} className={styles.factor}><span>{name}</span><span className={styles.pts}>{pts}</span></div>)}
            </Card>
          )}

          {section === "faq" && (
            <Card>
              <Title3 block>FAQ</Title3>
              {FAQ.map(([q, a]) => <div key={q}><Subtitle2 className={styles.h} block>{q}</Subtitle2><Body1 block className={styles.p}>{a}</Body1></div>)}
            </Card>
          )}

          {section === "glossary" && (
            <Card>
              <Title3 block>Glossary</Title3>
              <div style={{ marginTop: tokens.spacingVerticalM }}>
                {TERMS.map(([t, d]) => <div key={t} className={styles.term}><Body1 style={{ fontWeight: tokens.fontWeightSemibold }}>{t}</Body1><Caption1 className={styles.dim}>{d}</Caption1></div>)}
              </div>
            </Card>
          )}
        </div>
      </div>
    </div>
  );
}

function TaskModal({ task }: { task: Task }) {
  const styles = useStyles();
  return (
    <Dialog>
      <DialogTrigger disableButtonEnhancement><Button appearance="subtle" icon={<Open16Regular />}>View steps</Button></DialogTrigger>
      <DialogSurface>
        <DialogBody>
          <DialogTitle>{task.title}</DialogTitle>
          <DialogContent>
            {task.intro && <Body1 block className={styles.p}>{task.intro}</Body1>}
            {task.cli && <code className={styles.cli}>{task.cli}</code>}
            <ol className={styles.ol}>{task.steps.map((s, i) => <li key={i} className={styles.li}><Body1>{s}</Body1></li>)}</ol>
            {task.outro && <Caption1 className={styles.dim}>{task.outro}</Caption1>}
          </DialogContent>
          <DialogActions><DialogTrigger disableButtonEnhancement><Button appearance="primary">Close</Button></DialogTrigger></DialogActions>
        </DialogBody>
      </DialogSurface>
    </Dialog>
  );
}
