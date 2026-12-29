import { Suspense, lazy, useEffect, useRef, useState } from "react";
import {
  FluentProvider, Spinner, Select,
  Button, Tooltip,
  Menu, MenuTrigger, MenuPopover, MenuList, MenuItem,
  Toaster, useToastController, useId, Toast, ToastTitle, ToastBody,
} from "@fluentui/react-components";
import {
  GridDots20Regular, ShieldError20Regular, Share20Regular, DocumentTable20Regular,
  Server20Regular, Search20Regular, QuestionCircle20Regular, Clock20Regular,
  WeatherMoon20Regular, WeatherSunny20Regular, DocumentArrowUp20Regular,
  Memory16Regular, BoxMultiple20Regular, Flowchart20Regular, Cube20Regular, Target20Regular,
  ScanType20Regular, Beaker20Regular, Settings20Regular, MoreHorizontal20Regular,
} from "@fluentui/react-icons";
import { Conn, downloadInvestigation, getReport, readAnalysis, listReports, loadConn, ReportSummary, STORE_KEY } from "./api";
import { Analysis, OnAnalysis, SAMPLE, SAMPLE_INVENTORY, SAMPLE_RECOVERED } from "./data";
import { NotifyContext, Notify } from "./toast";
import { sentinelDark, sentinelLight } from "./styles/theme";
import { NavRail, NavGroup, NavItem } from "./components/NavRail";
import { GlobalSearch } from "./components/GlobalSearch";
import { Home } from "./components/Home";
import { AnalyzeDialog } from "./components/AnalyzeDialog";

// Route modules are code-split: each loads on first navigation, keeping the
// initial bundle (shell + Home) small. Home/AnalyzeDialog stay eager (shell).
const Vulnerabilities = lazy(() => import("./components/Vulnerabilities").then((m) => ({ default: m.Vulnerabilities })));
const Changes = lazy(() => import("./components/Operations").then(m => ({ default: m.Changes })));
const RuntimeGraph = lazy(() => import("./components/RuntimeGraph"));
const Reports = lazy(() => import("./components/Reports").then((m) => ({ default: m.Reports })));
const Fleet = lazy(() => import("./components/Fleet").then((m) => ({ default: m.Fleet })));
const Investigate = lazy(() => import("./components/Investigate").then((m) => ({ default: m.Investigate })));
const Timeline = lazy(() => import("./components/Timeline").then((m) => ({ default: m.Timeline })));
const Help = lazy(() => import("./components/Help").then((m) => ({ default: m.Help })));
const Admin = lazy(() => import("./components/Admin").then((m) => ({ default: m.Admin })));
const MemoryForensics = lazy(() => import("./components/capabilities").then((m) => ({ default: m.MemoryForensics })));
const RuntimeSBOM = lazy(() => import("./components/capabilities").then((m) => ({ default: m.RuntimeSBOM })));
const Reachability = lazy(() => import("./components/capabilities").then((m) => ({ default: m.Reachability })));
const ContainerAwareness = lazy(() => import("./components/capabilities").then((m) => ({ default: m.ContainerAwareness })));
const ExploitPrediction = lazy(() => import("./components/capabilities").then((m) => ({ default: m.ExploitPrediction })));

const Computer = lazy(() => import("./components/Computer"));
function desktopSession() {
  if (location.hostname !== "127.0.0.1") return null;
  const key = /^#local=([a-zA-Z0-9_-]{43})$/.exec(location.hash);
  if (key) {
    history.replaceState(null, "", location.pathname);
    sessionStorage.setItem("sentinel.local", key[1]);
  }
  return sessionStorage.getItem("sentinel.local");
}
const desktop = desktopSession();

type View =
  | "computer"
  | "overview" | "vulns" | "forensics" | "sbom" | "reach" | "graph" | "containers"
  | "exploit" | "timeline" | "reports" | "fleet" | "investigate" | "admin" | "help";

// Breadcrumb/title per view. Section doubles as the rail group it lives under.
const VIEW_META: Record<View, { section: string; page: string }> = {
  computer: { section: "Local", page: "This computer" },
  overview: { section: "Overview", page: "Runtime overview" },
  vulns: { section: "Risk", page: "Vulnerabilities" },
  reach: { section: "Risk", page: "Reachability" },
  exploit: { section: "Risk", page: "Exploit Prediction" },
  forensics: { section: "Forensics", page: "Memory Forensics" },
  sbom: { section: "Overview", page: "Runtime SBOM" },
  graph: { section: "Infrastructure", page: "Runtime Graph" },
  containers: { section: "Infrastructure", page: "Container Awareness" },
  timeline: { section: "Infrastructure", page: "Timeline" },
  investigate: { section: "Investigate", page: "Case & Evidence" },
  reports: { section: "Overview", page: "Reports" },
  fleet: { section: "Fleet", page: "Agent Fleet" },
  admin: { section: "Administration", page: "Users, Keys & Audit" },
  help: { section: "Help", page: "User Manual" },
};

const NAV_GROUPS: NavGroup[] = [
  ...(desktop ? [{ label: "Local", items: [{ id: "computer", label: "This computer", icon: <Server20Regular /> }] }] : []),
  { label: "Overview", items: [{ id: "overview", label: "Runtime overview", icon: <GridDots20Regular /> },
    { id: "sbom", label: "Runtime SBOM", icon: <BoxMultiple20Regular /> },
    { id: "reports", label: "Reports", icon: <DocumentTable20Regular /> }] },
  { label: "Risk", items: [
    { id: "vulns", label: "Vulnerabilities", icon: <ShieldError20Regular /> },
    { id: "reach", label: "Reachability", icon: <Flowchart20Regular /> },
    { id: "exploit", label: "Exploit Prediction", icon: <Target20Regular /> },
  ] },
  { label: "Forensics", items: [
    { id: "forensics", label: "Memory Forensics", icon: <Memory16Regular /> },
  ] },
  { label: "Infrastructure", items: [
    { id: "graph", label: "Runtime Graph", icon: <Share20Regular /> },
    { id: "containers", label: "Container Awareness", icon: <Cube20Regular /> },
    { id: "timeline", label: "Timeline", icon: <Clock20Regular /> },
  ] },
  { label: "Investigate", items: [
    { id: "investigate", label: "Case & Evidence", icon: <Search20Regular /> },
  ] },
  { label: "Fleet", items: [{ id: "fleet", label: "Agent Fleet", icon: <Server20Regular /> }] },
];
const NAV_FOOT: NavItem[] = [
  { id: "admin", label: "Administration", icon: <Settings20Regular /> },
  { id: "help", label: "Help", icon: <QuestionCircle20Regular /> },
];

const selectionKey = "sentinel.reportId";

export function App() {
  const [conn, setConn] = useState(loadConn);
  function changeSession(next: Conn | null) {
    if (next) sessionStorage.setItem(STORE_KEY, JSON.stringify(next));
    else sessionStorage.removeItem(STORE_KEY);
    sessionStorage.removeItem(selectionKey);
    setConn(next);
  }
  return <Dashboard key={conn ? "signed-in" : "guest"} conn={conn} changeSession={changeSession} />;
}

function Dashboard({ conn, changeSession }: { conn: Conn | null; changeSession: (next: Conn | null) => void }) {
  const [reports, setReports] = useState<ReportSummary[]>([]);
  const [selected, setSelected] = useState("");
  const [loading, setLoading] = useState(false);
  const [failed, setFailed] = useState(false);
  const revision = useRef(0);
  const historyRequest = useRef(0);

  function select(id: string) {
    revision.current++;
    setLoading(false);
    setSelected(id);
    if (id) sessionStorage.setItem(selectionKey, id);
    else sessionStorage.removeItem(selectionKey);
  }

  async function exportReport(bom: boolean) {
    if (!conn || !selected) return;
    try {
      const report = await downloadInvestigation(conn, selected, bom);
      const link = document.createElement("a");
      link.href = URL.createObjectURL(report);
      link.download = bom ? "runtime.cdx.json" : "investigation-" + selected + ".json";
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    } catch {
      notify({ intent: "error", title: "Could not export report" });
    }
  }

  async function openReport(report: ReportSummary) {
    if (!conn) return;
    const request = ++revision.current;
    setLoading(true);
    try {
      const result = await getReport(conn, report.id);
      if (request !== revision.current) return;
      select(report.id);
      setAnalysis(result);
      setSource(report.name);
      setFocus(undefined);
      setActive(null);
    } catch (error) {
      if (request !== revision.current) return;
      setLoading(false);
      setFailed(true);
      notify({ intent: "error", title: "Could not open analysis", body: String(error) });
    }
  }

  async function refreshHistory(restore: boolean) {
    if (!conn) return;
    const request = ++historyRequest.current;
    const initialSelection = revision.current;
    setFailed(false);
    try {
      const rows = await listReports(conn);
      if (request !== historyRequest.current) return;
      setReports(rows);
      const last = sessionStorage.getItem(selectionKey);
      if (restore && initialSelection === revision.current && rows.length) await openReport(rows.find(r => r.id === last) ?? rows[0]);
    } catch {
      if (request === historyRequest.current) setFailed(true);
    }
  }

  useEffect(() => {
    refreshHistory(true);
    return () => { revision.current++; historyRequest.current++; };
  }, [conn]);

  const [view, setView] = useState<View>(desktop ? "computer" : "overview");
  const [analysis, setAnalysis] = useState<Analysis>({ findings: [], recovered: null, inventory: [] });
  const { findings, recovered, inventory } = analysis;
  const [active, setActive] = useState<string | null>(null);
  const [source, setSource] = useState("No data");
  const [theme, setTheme] = useState(() => localStorage.getItem("sentinel.theme") || "dark");
  const [collapsed, setCollapsed] = useState(() => localStorage.getItem("sentinel.rail") === "1");
  const [analyzeOpen, setAnalyzeOpen] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);

  const toasterId = useId("toaster");
  const { dispatchToast } = useToastController(toasterId);
  const notify: Notify = ({ title, body, intent = "info" }) =>
    dispatchToast(<Toast><ToastTitle>{title}</ToastTitle>{body && <ToastBody>{body}</ToastBody>}</Toast>, { intent });

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("sentinel.theme", theme);
  }, [theme]);
  useEffect(() => { localStorage.setItem("sentinel.rail", collapsed ? "1" : "0"); }, [collapsed]);

  const [focus, setFocus] = useState<string>();
  const go = (v: View, id?: string) => { setFocus(id); setView(v); };
  const openCve = (cve: string) => { setActive(cve); go("vulns"); };

  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      const tag = (e.target as HTMLElement).tagName;
      if (e.key === "/" && tag !== "INPUT" && tag !== "TEXTAREA") {
        e.preventDefault(); (document.querySelector(".gsearch input") as HTMLElement | null)?.focus();
      }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  function onFile(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    file.text().then((txt) => {
      try {
        const data = readAnalysis(JSON.parse(txt));
        select(""); setAnalysis(data); setSource(file.name); setActive(null); go(data.inventory.length ? "sbom" : "vulns");
      } catch { notify({ intent: "error", title: "Could not open report", body: "The file is not a valid analysis report." }); }
    });
  }
  const loadSample = () => { select(""); setAnalysis({ findings: SAMPLE, recovered: SAMPLE_RECOVERED, inventory: SAMPLE_INVENTORY }); setSource("Sample data"); setFocus(undefined); setActive(null); };
  const onFindings: OnAnalysis = (result, name) => {
    select(result.id);
    refreshHistory(false);
    setAnalysis(result); setSource(name); setActive(null); go(result.inventory.length ? "sbom" : "vulns");
  };

  const reachable = findings.filter((f) => f.reachable === true).length;
  const showCounts = view === "overview" || view === "vulns" || view === "graph" || view === "sbom" || view === "reach" || view === "exploit";
  const meta = VIEW_META[view];

  return (
    <FluentProvider theme={theme === "dark" ? sentinelDark : sentinelLight} className="app-shell">
      <NotifyContext.Provider value={notify}>
        <Toaster toasterId={toasterId} position="top-end" />

        <NavRail
          groups={NAV_GROUPS} foot={NAV_FOOT} active={view} collapsed={collapsed}
          onNavigate={(id) => go(id as View)} onToggleCollapse={() => setCollapsed((c) => !c)}
        />

        <div className="main-col">
          <header className="topbar">
            <div className="crumb">
              <span className="crumb-section">{meta.section}</span>
              <span className="crumb-sep">/</span>
              <span className="crumb-page">{meta.page}</span>
            </div>
            <span className="topbar-spacer" />
            <div className="topbar-actions">
              {!conn ? (
                <Button appearance="subtle" icon={<Clock20Regular />} onClick={() => go("fleet")}>My analyses</Button>
              ) : failed ? (
                <Button onClick={() => refreshHistory(!selected)}>Retry history</Button>
              ) : (
                <Select aria-label="My analyses" title="My analyses" style={{ maxWidth: "min(26vw, 320px)" }}
                  value={loading ? "" : selected} disabled={loading || !reports.length}
                  onChange={(_, data) => {
                    const row = reports.find(r => r.id === data.value);
                    if (row) openReport(row);
                  }}>
                  <option value="" disabled>{loading ? "Loading analysis…" : reports.length ? "My analyses" : "No saved analyses"}</option>
                  {reports.map(r => (
                    <option key={r.id} value={r.id}>
                      {r.name} · {new Date(r.ts * 1000).toLocaleString()} · {r.mode} · {r.components ?? "Unknown"} components · {r.findings} findings
                    </option>
                  ))}
                </Select>
              )}
              <GlobalSearch inventory={inventory} findings={findings} onOpenCve={openCve} onNavigate={(v) => go(v as View)} />
              <Button appearance="primary" icon={<ScanType20Regular />} onClick={() => setAnalyzeOpen(true)}>Analyze</Button>
              <input ref={fileRef} type="file" accept="application/json,.json" onChange={onFile} style={{ display: "none" }} />
              <Menu>
                <MenuTrigger disableButtonEnhancement>
                  <Button appearance="subtle" icon={<MoreHorizontal20Regular />} aria-label="More actions" />
                </MenuTrigger>
                <MenuPopover>
                  <MenuList>
                    <MenuItem icon={<DocumentArrowUp20Regular />} onClick={() => fileRef.current?.click()}>Open report</MenuItem>
                    <MenuItem icon={<Beaker20Regular />} onClick={loadSample}>Load sample data</MenuItem>
                  </MenuList>
                </MenuPopover>
              </Menu>
              <Tooltip content={theme === "dark" ? "Switch to light mode" : "Switch to dark mode"} relationship="label">
                <Button appearance="subtle" icon={theme === "dark" ? <WeatherSunny20Regular /> : <WeatherMoon20Regular />}
                  onClick={() => setTheme((t) => (t === "dark" ? "light" : "dark"))} />
              </Tooltip>
            </div>
          </header>

          <main className="content">
            <Suspense key={selected} fallback={<div style={{ display: "flex", justifyContent: "center", padding: "48px" }}><Spinner label="Loading…" /></div>}>
              {view === "computer" && desktop && <Computer token={desktop} onOpen={(report, name) => {
                select(""); setAnalysis(report); setSource(name); setActive(null); go("sbom");
              }} />}
              {view === "overview" && <Home comparison={analysis.comparison} scope={analysis.metadata?.feed_scope} context={recovered?.context} inventory={inventory} findings={findings} source={source} onNavigate={(v) => go(v as View)} onOpenReport={() => fileRef.current?.click()} onLoadSample={loadSample} onOpenCve={openCve} onFindings={onFindings} />}
              {view === "vulns" && <>
                <p>Advisory coverage: {analysis.metadata?.feed_scope ?? "unknown"}</p>
                <Vulnerabilities findings={findings} active={active} onActivate={id => { setFocus(undefined); setActive(id); }}
                  focus={focus} onEvidence={analysis.metadata?.engine_version === "2.4" ? id => go("graph", id) : undefined} />
              </>}
              {view === "forensics" && <MemoryForensics analysis={analysis} source={source} onFindings={onFindings} />}
              {view === "sbom" && <RuntimeSBOM analysis={analysis} onOpenCve={openCve} />}
              {view === "reach" && <Reachability findings={findings} onOpenCve={openCve} />}
              {view === "graph" && <RuntimeGraph key={analysis.metadata?.evidence_hash} report={analysis} active={active}
                focus={focus} onFinding={id => go("vulns", id)} />}
              {view === "containers" && <ContainerAwareness context={recovered?.context} findings={findings} onOpenCve={openCve} />}
              {view === "exploit" && <ExploitPrediction findings={findings} onOpenCve={openCve} />}
              {view === "timeline" && <Timeline conn={conn} />}
              {view === "reports" && conn && (
                <section aria-label="My analyses" style={{ marginBottom: 20 }}>
                  <h2>My analyses</h2>
                  {selected && reports.length > 1 && <Changes conn={conn} reports={reports} current={selected} />}
                  {selected && <Button size="small" onClick={() => exportReport(false)}>Export investigation</Button>}
                  {selected && inventory.length > 0 && <Button size="small" onClick={() => exportReport(true)}>CycloneDX 1.6 (JSON)</Button>}
                  <Button size="small" disabled={loading} onClick={() => refreshHistory(false)}>Refresh history</Button>
                  {!reports.length && <p>{failed ? "History unavailable." : "No saved analyses yet."}</p>}
                  <div style={{ maxHeight: "30vh", overflowY: "auto" }}>
                    {reports.map(r => (
                      <div key={r.id} style={{ display: "flex", alignItems: "center", flexWrap: "wrap", gap: 12, paddingBlock: 4 }}>
                        <Button appearance={r.id === selected ? "primary" : "secondary"}
                          aria-pressed={r.id === selected} disabled={loading} onClick={() => openReport(r)}
                          style={{ overflowWrap: "anywhere" }}>{r.name}</Button>
                        <span>{new Date(r.ts * 1000).toLocaleString()} · {r.mode} · {r.components ?? "Unknown"} components · {r.findings} findings</span>
                      </div>
                    ))}
                  </div>
                </section>
              )}
              {view === "reports" && <Reports analysis={analysis} source={source} />}
              {view === "fleet" && <Fleet onFindings={onFindings} conn={conn} setConn={changeSession} />}
              {view === "investigate" && <Investigate />}
              {view === "admin" && <Admin />}
              {view === "help" && <Help />}
            </Suspense>
          </main>

          <footer className="statusbar">
            <span className="status-dot">{view === "computer" ? "Local inspection" : selected || inventory.length || findings.length ? `Connected to ${source}` : "No data loaded"}</span>
            {showCounts && (
              <span className="status-right">
                <span><span className="num">{inventory.length}</span> components</span>
                <span><span className="num">{findings.length}</span> findings</span>
                <span><span className="num">{reachable}</span> reachable</span>
              </span>
            )}
          </footer>
        </div>

        <AnalyzeDialog open={analyzeOpen} onOpenChange={setAnalyzeOpen} onFindings={onFindings} />
      </NotifyContext.Provider>
    </FluentProvider>
  );
}
