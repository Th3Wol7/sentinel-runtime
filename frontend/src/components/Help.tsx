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
  { title: "Scan this computer", intro: "Which processes contacted public addresses during a five-minute sample? To check closed Windows apps, use Installed apps instead.",
    steps: ["In Running apps choose Scan this computer. Supported names and versions go to NVD or OSV. Public peer addresses are compared locally.",
      "Review the five-minute sample, expand priority rows and check feed coverage. Save the JSON before starting another scan.",
      "Check the publisher, backups and service downtime. Run the suggested command in the repository terminal to review managed updates. Restart and scan again."] },
  { title: "Inspect a running application", intro: "Which libraries are mapped into this process now? Use a trace if you need to establish which functions ran.", cli: "python start.py",
    steps: ["Use the launched tab. Search Running apps by name or PID and check the start time.",
      "Review TCP peers and listeners. Optionally enable DROP for local network matching or load an exact IP list.",
      "Choose Capture libraries. Save the capture or open its runtime SBOM. Check the publisher before acting on a match."] },
  { title: "Review HTTP requests",
    steps: ["Export a sanitized HAR from your own network tools.",
      "Open This computer, then HTTP requests. Select the file and review destinations, request types and reported sizes.",
      "Filter for cleartext HTTP and field indicators. Verify sensitive fields in the app. The log cannot prove delivery or process identity.",
      "Clear the summary and protect your original file."] },
  { title: "Scan all installed Windows apps", intro: "Which registered versions match an advisory? This scan includes closed applications and hidden components.",
    steps: ["On Windows, open Installed apps. Select a version to see its registrations. Use Show frameworks and resources to include components or Raw registrations to list each record.",
      "Choose Scan all for a fresh check of every product version. Running apps appear first. Filter to Update or Review and expand a result for evidence.",
      "Live NVD checks send product names, versions or identifiers externally. Unchecked means there is no verdict. Remove an affected app only if you can retire or replace it.",
      "Running indicates a process match at the last refresh. Expand the process for its start time and match method. A missing badge is inconclusive.",
      "Optional live checks send product identifiers to NVD and can take hours. Choose Stop scan to keep partial results.",
      "For an ambiguous product, use Find product in NVD in the registration browser. Compare the publisher and version before choosing an identifier.",
      "Read the publisher’s guidance. A registration does not establish execution and an empty lookup does not establish safety."] },
  { title: "Check a folder or drive", intro: "What package metadata is on disk? This cannot tell you which process used a package.",
    steps: ["Open This computer and choose Folder or drive. Select a folder you can read.",
      "Check the visited and skipped counts. A stopped scan covers only the files already visited.",
      "Review names and versions before sending a page to OSV. Check Windows products separately with NVD."] },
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
  { title: "Analyze a capture or reopen a report",
    intro: "Use Analyze for new evidence. Use Open report to read an existing result.",
    steps: ["Sign in to the control plane. Select Analyze and choose a target snapshot or supported memory artifact.",
      "For a Python workload, optionally add a CycloneDX or SPDX 2.3 build for comparison, or a matching source archive to look for static paths.",
      "Open Runtime SBOM to check all components. Then review Vulnerabilities for matches. Use My analyses to return to a saved report.",
      "For standalone review, choose Open report and select report.json. A findings-only array cannot recover packages without findings."] },
  { title: "Acquire memory from a host", intro: "Use a process you are authorized to inspect. Replace 1234 with its current PID. Protect the output because it may contain secrets.",
    cli: "cat /proc/1234/maps > maps.txt     # Linux shell\nsentinel-memory-parser 1234 --capture-dump proc.dmp     # Windows",
    steps: ["Choose the command for the target operating system. The Windows command requires the native parser.",
      "Upload the saved maps file or minidump with Analyze. Check the target and acquisition time before interpreting the results."] },
  { title: "Enroll a live agent", intro: "Agents send heartbeats. Configure --artifact or --workload-dir to relay captures from cooperating workloads.",
    steps: ["On Fleet, click Enroll agent (admin).", "Copy the generated command (Host CLI or Docker) and run it on the host.", "Watch the wizard confirm when the agent checks in; it appears under Fleet and is searchable under Investigate."] },
  { title: "Investigate an incident", intro: "Search evidence, keep case notes, and ask the grounded assistant.",
    steps: ["Open Investigate and search processes, components, vulnerabilities, memory addresses, or containers.", "Name a case and add notes; save it to bookmark.", "Ask the assistant - it answers only from the case evidence, with citations.", "Open the Timeline for the reconstructed sequence of events."] },
  { title: "Triage and report", intro: "Review observed calls, priority and score before exporting.",
    steps: ["Check deployment priorities on Runtime overview.", "In Vulnerabilities, select a finding for its full risk breakdown.", "Open Reports for text, CSV and JSON. Saved inventories also support validated CycloneDX 1.6 JSON."] },
];

// [capability, what it does, where in the UI you use it]
const CAPABILITIES: [string, string, string][] = [
  ["Memory Forensics", "Which files were mapped, and which regions warrant inspection? An anomaly alone cannot establish compromise.", "Open Memory Forensics and compare the observation with the captured process and a trusted build."],
  ["Runtime SBOM", "Distributions, unresolved modules and native libraries, including those without advisory matches.", "Overview -> Runtime SBOM. Expand a component to inspect evidence and any advisory matches."],
  ["Reachability Analysis", "Can this code lead to the affected function? A source path is an inference. A recorded call is direct evidence.", "Risk -> Reachability. Check for observed calls."],
  ["Runtime Graph", "Explore inventory and process relationships, including components without findings.", "Infrastructure -> Runtime Graph. Select a relationship to inspect evidence or open Finding paths for the diagram."],
  ["Container Awareness", "Which workload labels and privileges were supplied? Verify their source before relying on them.", "Open Container Awareness and compare the labels with deployment records."],
  ["Exploit Prediction", "Review supplied EPSS and KEV signals.", "Risk -> Exploit Prediction, when present in the feed."],
];
const RISK_FACTORS: [string, string][] = [
  ["Severity", "+40 critical · +30 high · +15 medium · +5 low · +10 other"],
  ["Loaded", "+30"],
  ["Exploitation likelihood (EPSS)", "Probability × 20"],
  ["Known exploited (CISA KEV)", "+10"],
  ["Call or path", "+15 once · −5 static miss · 0 unknown"],
  ["Internet exposure in context", "+15"],
  ["Root or privileged", "+10 once"],
  ["Business criticality", "+20 critical · +10 high · 0 normal · −10 low"],
];
const FAQ: [string, string][] = [
  ["Do I need API keys or env vars?", "The launcher creates local credentials. This computer uses a temporary browser key. No API key is required for the local checks."],
  ["Does it work offline?", "First setup needs internet access. Local inventory and HAR review work offline after setup. Network lists, NVD and OSV require connectivity. Offline analysis defaults to sample rules. Live analysis sends packages and versions to OSV, sends CVE IDs to FIRST and checks CISA KEV."],
  ["Why might a high-severity finding outrank a critical one?", "A high-severity match with a recorded load and call scores 30 + 30 + 15 = 75 before other factors. Compare each finding’s breakdown and priority reason."],
  ["Can I remove an unused dependency?", "First test optional routes, background tasks and error handling. An inactive package in one capture can be necessary in another."],
  ["Why does a running application have no badge?", "Sentinel needs a process match at the time of the snapshot. Missing metadata, restricted access or a version mismatch can leave an app unmatched."],
];
const TERMS: [string, string][] = [
  ["Installed", "Package metadata identifies a component in the target environment."],
  ["Loaded", "A module, class source or mapped library was observed during collection."],
  ["Executed", "The trace recorded activity in a module. Check observed calls for the exact advisory-listed function."],
  ["Reachable", "The analyzer found a path or recorded a call. Check the method before treating it as executed."],
  ["Unchecked", "There was insufficient identity, version or advisory coverage for a verdict."],
  ["Runtime risk", "A priority score from 0 to 100. The detail panel shows the contributions."],
  ["EPSS", "Predicted probability of exploitation in the wild within 30 days."],
  ["CISA KEV", "A catalog of vulnerabilities exploited in the wild. Check local applicability separately."],
  ["Capture", "A /proc maps file, ELF core, Windows minidump, or module snapshot."],
];

const SECTIONS: [string, string][] = [
  ["overview", "Overview"], ["start", "Get started"], ["signin", "Sign in & credentials"], ["tasks", "How-to tasks"],
  ["capabilities", "Capabilities"], ["integration", "Plugin and MCP"], ["risk", "Risk model"], ["faq", "FAQ"], ["glossary", "Glossary"],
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
              <Title3 block>What do you want to check?</Title3>
              <Body1 block className={mergeClasses(styles.p, styles.dim)} style={{ marginTop: tokens.spacingVerticalM }}>
                For open connections, choose <strong>Running apps → Scan this computer</strong>. For registered Windows
                versions, choose <strong>Installed apps → Scan all</strong>. For a service you develop, trace a representative
                request and open its report. Compare the inventory with the recorded calls before deciding what to patch.
              </Body1>
              <Body1 block className={styles.dim}>Start with “Get started”, then “How-to tasks”.</Body1>
            </Card>
          )}

          {section === "start" && (
            <Card>
              <Title3 block>Run the platform</Title3>
              <Body1 block className={styles.p} style={{ marginTop: tokens.spacingVerticalM }}>Double-click Start Sentinel.cmd on Windows or run this command at the repository root. Use Python 3.10 or newer with Tk and Node.js 22.14 or newer with npm. The first setup downloads dependencies. Use the tab that opens for This computer.</Body1>
                <code className={styles.cli}>python start.py</code>
              <Body1 block className={styles.dim}>For shared deployments, see the Helm and Docker guides. A hosted dashboard cannot inspect the computer running your browser.</Body1>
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
              <Title3 block>Run a task from an MCP client</Title3>
              <Body1 block className={styles.p}>The plugin starts <code>sentinel-mcp</code> on the client’s host. Its workstation session is separate from this browser. Install the packages listed in <code>plugin/README.md</code> and configure the command from <code>plugin/mcp.json</code>.</Body1>
              <Subtitle2 className={styles.h} block>Check permissions first</Subtitle2>
              <Body1 block className={styles.p}>Call <code>capabilities</code> to see configured permissions and operation names. Keep credentials in the server environment. Enable local inspection only on a trusted host.</Body1>
              <Subtitle2 className={styles.h} block>Check installed versions</Subtitle2>
              <Body1 block className={styles.p}>On Windows, enable <code>SENTINEL_MCP_LOCAL=1</code> and call <code>workstation</code> with these arguments.</Body1>
              <code className={styles.cli}>{'{"operation":"installed-scan","body":{"action":"start"}}'}</code>
              <Body1 block className={styles.p}>Use status for later pages. Read the unchecked count before drawing conclusions. Live checks require separate consent and online permission.</Body1>
              <Subtitle2 className={styles.h} block>Read a saved report</Subtitle2>
              <Body1 block className={styles.p}>With the control plane configured, call <code>dashboard_read</code> with the reports operation. Use the selected ID with report or cyclonedx. Only approve writes after checking the operation and resource.</Body1>
            </Card>
          )}

          {section === "risk" && (
            <Card>
              <Title3 block>How the risk score works</Title3>
              <Body1 block className={styles.p} style={{ marginTop: tokens.spacingVerticalM }}>Add the contributions below, round to one decimal and limit the result to 0 through 100. The score helps order work. It is not a probability. In Vulnerabilities, check the breakdown and priority reason for the selected finding.</Body1>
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
