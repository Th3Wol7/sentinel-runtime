import { Suspense, lazy, useEffect, useRef, useState } from "react";
import {
  FluentProvider, Spinner,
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
import { Finding, Recovered, SAMPLE, SAMPLE_RECOVERED } from "./data";
import { NotifyContext, Notify } from "./toast";
import { sentinelDark, sentinelLight } from "./styles/theme";
import { NavRail, NavGroup, NavItem } from "./components/NavRail";
import { GlobalSearch } from "./components/GlobalSearch";
import { Home } from "./components/Home";
import { AnalyzeDialog } from "./components/AnalyzeDialog";

// Route modules are code-split: each loads on first navigation, keeping the
// initial bundle (shell + Home) small. Home/AnalyzeDialog stay eager (shell).
const Vulnerabilities = lazy(() => import("./components/Vulnerabilities").then((m) => ({ default: m.Vulnerabilities })));
const AttackGraph = lazy(() => import("./components/AttackGraph").then((m) => ({ default: m.AttackGraph })));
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

type View =
  | "overview" | "vulns" | "forensics" | "sbom" | "reach" | "graph" | "containers"
  | "exploit" | "timeline" | "reports" | "fleet" | "investigate" | "admin" | "help";

// Breadcrumb/title per view. Section doubles as the rail group it lives under.
const VIEW_META: Record<View, { section: string; page: string }> = {
  overview: { section: "Overview", page: "Command Centre" },
  vulns: { section: "Risk", page: "Vulnerabilities" },
  reach: { section: "Risk", page: "Reachability" },
  exploit: { section: "Risk", page: "Exploit Prediction" },
  forensics: { section: "Forensics", page: "Memory Forensics" },
  sbom: { section: "Forensics", page: "Runtime SBOM" },
  graph: { section: "Infrastructure", page: "Attack Graph" },
  containers: { section: "Infrastructure", page: "Container Awareness" },
  timeline: { section: "Infrastructure", page: "Timeline" },
  investigate: { section: "Investigate", page: "Case & Evidence" },
  reports: { section: "Investigate", page: "Reports" },
  fleet: { section: "Fleet", page: "Agent Fleet" },
  admin: { section: "Administration", page: "Users, Keys & Audit" },
  help: { section: "Help", page: "User Manual" },
};

const NAV_GROUPS: NavGroup[] = [
  { label: "Overview", items: [{ id: "overview", label: "Command Centre", icon: <GridDots20Regular /> }] },
  { label: "Risk", items: [
    { id: "vulns", label: "Vulnerabilities", icon: <ShieldError20Regular /> },
    { id: "reach", label: "Reachability", icon: <Flowchart20Regular /> },
    { id: "exploit", label: "Exploit Prediction", icon: <Target20Regular /> },
  ] },
  { label: "Forensics", items: [
    { id: "forensics", label: "Memory Forensics", icon: <Memory16Regular /> },
    { id: "sbom", label: "Runtime SBOM", icon: <BoxMultiple20Regular /> },
  ] },
  { label: "Infrastructure", items: [
    { id: "graph", label: "Attack Graph", icon: <Share20Regular /> },
    { id: "containers", label: "Container Awareness", icon: <Cube20Regular /> },
    { id: "timeline", label: "Timeline", icon: <Clock20Regular /> },
  ] },
  { label: "Investigate", items: [
    { id: "investigate", label: "Case & Evidence", icon: <Search20Regular /> },
    { id: "reports", label: "Reports", icon: <DocumentTable20Regular /> },
  ] },
  { label: "Fleet", items: [{ id: "fleet", label: "Agent Fleet", icon: <Server20Regular /> }] },
];
const NAV_FOOT: NavItem[] = [
  { id: "admin", label: "Administration", icon: <Settings20Regular /> },
  { id: "help", label: "Help", icon: <QuestionCircle20Regular /> },
];

export function App() {
  const [view, setView] = useState<View>("overview");
  const [findings, setFindings] = useState<Finding[]>([]);
  const [recovered, setRecovered] = useState<Recovered>(null);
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

  const go = (v: View) => setView(v);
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
        const data = JSON.parse(txt);
        if (!Array.isArray(data) || !data.every((d) => d && typeof d.cve === "string")) throw new Error("bad");
        setFindings(data as Finding[]); setSource(file.name); setActive(null); setRecovered(null); go("vulns");
      } catch { notify({ intent: "error", title: "Could not open report", body: "The file is not a valid analysis report." }); }
    });
  }
  const loadSample = () => { setFindings(SAMPLE); setSource("Sample data"); setRecovered(SAMPLE_RECOVERED); setActive(null); };
  const onFindings = (f: Finding[], name: string, rec: Recovered) => {
    setFindings(f); setSource(name); setRecovered(rec); setActive(null); go("vulns");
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
              <GlobalSearch findings={findings} onOpenCve={openCve} onNavigate={(v) => go(v as View)} />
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
            <Suspense fallback={<div style={{ display: "flex", justifyContent: "center", padding: "48px" }}><Spinner label="Loading…" /></div>}>
              {view === "overview" && <Home findings={findings} source={source} onNavigate={(v) => go(v as View)} onOpenReport={() => fileRef.current?.click()} onLoadSample={loadSample} onOpenCve={openCve} onFindings={onFindings} />}
              {view === "vulns" && <Vulnerabilities findings={findings} active={active} onActivate={setActive} />}
              {view === "forensics" && <MemoryForensics recovered={recovered} source={source} onFindings={onFindings} />}
              {view === "sbom" && <RuntimeSBOM findings={findings} onOpenCve={openCve} />}
              {view === "reach" && <Reachability findings={findings} onOpenCve={openCve} />}
              {view === "graph" && <AttackGraph findings={findings} active={active} />}
              {view === "containers" && <ContainerAwareness findings={findings} onOpenCve={openCve} />}
              {view === "exploit" && <ExploitPrediction findings={findings} onOpenCve={openCve} />}
              {view === "timeline" && <Timeline />}
              {view === "reports" && <Reports findings={findings} source={source} />}
              {view === "fleet" && <Fleet />}
              {view === "investigate" && <Investigate />}
              {view === "admin" && <Admin />}
              {view === "help" && <Help />}
            </Suspense>
          </main>

          <footer className="statusbar">
            <span className="status-dot">{findings.length ? `Connected to ${source}` : "No data loaded"}</span>
            {showCounts && (
              <span className="status-right">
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
