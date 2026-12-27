import { useEffect, useMemo, useRef, useState } from "react";
import {
  FluentProvider, webLightTheme, webDarkTheme, makeStyles, tokens, shorthands,
  Button, Input, Caption1, Tooltip,
  Toaster, useToastController, useId, Toast, ToastTitle, ToastBody,
} from "@fluentui/react-components";
import {
  GridDots20Regular, ShieldError20Regular, Share20Regular, DocumentTable20Regular,
  Server20Regular, Search20Regular, QuestionCircle20Regular, Clock20Regular,
  WeatherMoon20Regular, WeatherSunny20Regular, DocumentArrowUp20Regular,
  Memory16Regular, BoxMultiple20Regular, Flowchart20Regular, Cube20Regular, Target20Regular,
  ScanType20Regular, Beaker20Regular, Settings20Regular,
} from "@fluentui/react-icons";
import { Finding, Recovered, SAMPLE } from "./data";
import { NotifyContext, Notify } from "./toast";
import { Ribbon, RibbonTab } from "./components/Ribbon";
import { Home } from "./components/Home";
import { Vulnerabilities } from "./components/Vulnerabilities";
import { AttackGraph } from "./components/AttackGraph";
import { Reports } from "./components/Reports";
import { Fleet } from "./components/Fleet";
import { Investigate } from "./components/Investigate";
import { Timeline } from "./components/Timeline";
import { Help } from "./components/Help";
import { Admin } from "./components/Admin";
import { AnalyzeDialog } from "./components/AnalyzeDialog";
import { MemoryForensics, RuntimeSBOM, Reachability, ContainerAwareness, ExploitPrediction } from "./components/capabilities";

type View =
  | "overview" | "vulns" | "forensics" | "sbom" | "reach" | "graph" | "containers"
  | "exploit" | "timeline" | "reports" | "fleet" | "investigate" | "admin" | "help";

const useStyles = makeStyles({
  root: { display: "flex", flexDirection: "column", height: "100svh", backgroundColor: tokens.colorNeutralBackground2 },
  header: {
    display: "flex", alignItems: "center", gap: tokens.spacingHorizontalM,
    ...shorthands.padding(tokens.spacingVerticalS, tokens.spacingHorizontalL),
    backgroundColor: tokens.colorNeutralBackground1,
    ...shorthands.borderTop("3px", "solid", tokens.colorBrandStroke1),
  },
  brand: { fontWeight: tokens.fontWeightBold, fontSize: tokens.fontSizeBase500 },
  sub: { color: tokens.colorNeutralForeground3 },
  spacer: { flex: 1 },
  controls: { display: "flex", alignItems: "center", gap: tokens.spacingHorizontalS, flexWrap: "wrap", justifyContent: "flex-end" },
  content: { flex: 1, minWidth: 0, minHeight: 0, overflowY: "auto", ...shorthands.padding(tokens.spacingVerticalL, tokens.spacingHorizontalXL) },
  status: {
    display: "flex", justifyContent: "space-between", alignItems: "center",
    ...shorthands.padding(tokens.spacingVerticalXS, tokens.spacingHorizontalL),
    backgroundColor: tokens.colorNeutralBackground1, ...shorthands.borderTop("1px", "solid", tokens.colorNeutralStroke2),
    color: tokens.colorNeutralForeground3,
  },
  num: { fontVariantNumeric: "slashed-zero tabular-nums", fontWeight: tokens.fontWeightSemibold },
});

function matches(f: Finding, q: string): boolean {
  const s = q.toLowerCase();
  return f.distribution.toLowerCase().includes(s) || f.cve.toLowerCase().includes(s) || f.version.toLowerCase().includes(s);
}

export function App() {
  const styles = useStyles();
  const [view, setView] = useState<View>("overview");
  const [ribbonTab, setRibbonTab] = useState("home");
  const [findings, setFindings] = useState<Finding[]>(SAMPLE);
  const [recovered, setRecovered] = useState<Recovered>(null);
  const [active, setActive] = useState<string | null>(null);
  const [source, setSource] = useState("Sample data");
  const [filter, setFilter] = useState("");
  const [theme, setTheme] = useState(() => localStorage.getItem("sentinel.theme") || "light");
  const [analyzeOpen, setAnalyzeOpen] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);
  const filterRef = useRef<HTMLInputElement>(null);

  const toasterId = useId("toaster");
  const { dispatchToast } = useToastController(toasterId);
  const notify: Notify = ({ title, body, intent = "info" }) =>
    dispatchToast(<Toast><ToastTitle>{title}</ToastTitle>{body && <ToastBody>{body}</ToastBody>}</Toast>, { intent });

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("sentinel.theme", theme);
  }, [theme]);

  // view -> which ribbon tab owns it, so navigating keeps the ribbon in sync.
  const TAB_OF: Record<View, string> = {
    overview: "home", vulns: "risk", forensics: "forensics", sbom: "forensics", reach: "risk",
    graph: "infra", containers: "infra", exploit: "risk", timeline: "infra",
    reports: "investigate", fleet: "fleet", investigate: "investigate", admin: "admin", help: "help",
  };
  const go = (v: View) => { setView(v); setRibbonTab(TAB_OF[v]); };
  const openCve = (cve: string) => { setActive(cve); go("vulns"); };

  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      const tag = (e.target as HTMLElement).tagName;
      if (e.key === "/" && tag !== "INPUT" && tag !== "TEXTAREA") {
        e.preventDefault(); go("vulns"); setTimeout(() => filterRef.current?.focus(), 0);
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
  const loadSample = () => { setFindings(SAMPLE); setSource("Sample data"); setRecovered(null); setActive(null); };
  const onFindings = (f: Finding[], name: string, rec: Recovered) => {
    setFindings(f); setSource(name); setRecovered(rec); setActive(null); go("vulns");
  };

  const shown = useMemo(() => (filter ? findings.filter((f) => matches(f, filter)) : findings), [findings, filter]);
  const reachable = shown.filter((f) => f.reachable === true).length;
  const showFilter = view === "vulns" || view === "graph";

  const cmd = (id: string, label: string, icon: JSX.Element, v: View) => ({ id, label, icon, onClick: () => go(v), active: view === v });
  const tabs: RibbonTab[] = [
    { id: "home", label: "Home", groups: [
      { label: "Analysis", commands: [
        { id: "analyze", label: "Analyze capture", icon: <ScanType20Regular />, onClick: () => setAnalyzeOpen(true) },
        { id: "open", label: "Open report", icon: <DocumentArrowUp20Regular />, onClick: () => fileRef.current?.click() },
        { id: "sample", label: "Load sample", icon: <Beaker20Regular />, onClick: loadSample },
      ] },
      { label: "Overview", commands: [cmd("ov", "Command centre", <GridDots20Regular />, "overview"), cmd("vl", "Vulnerabilities", <ShieldError20Regular />, "vulns")] },
    ] },
    { id: "forensics", label: "Forensics", groups: [
      { label: "Acquire", commands: [{ id: "an2", label: "Analyze capture", icon: <ScanType20Regular />, onClick: () => setAnalyzeOpen(true) }] },
      { label: "Recover", commands: [cmd("mf", "Memory Forensics", <Memory16Regular />, "forensics"), cmd("sb", "Runtime SBOM", <BoxMultiple20Regular />, "sbom")] },
    ] },
    { id: "risk", label: "Risk", groups: [
      { label: "Findings", commands: [cmd("vl2", "Vulnerabilities", <ShieldError20Regular />, "vulns")] },
      { label: "Lenses", commands: [cmd("re", "Reachability", <Flowchart20Regular />, "reach"), cmd("ex", "Exploit Prediction", <Target20Regular />, "exploit")] },
    ] },
    { id: "infra", label: "Infrastructure", groups: [
      { label: "Map", commands: [cmd("gr", "Attack Graph", <Share20Regular />, "graph"), cmd("co", "Container Awareness", <Cube20Regular />, "containers")] },
      { label: "Events", commands: [cmd("ti", "Timeline", <Clock20Regular />, "timeline")] },
    ] },
    { id: "investigate", label: "Investigate", groups: [
      { label: "Case", commands: [cmd("in", "Evidence & assistant", <Search20Regular />, "investigate")] },
      { label: "Output", commands: [cmd("rp", "Reports", <DocumentTable20Regular />, "reports")] },
    ] },
    { id: "fleet", label: "Fleet", groups: [
      { label: "Agents", commands: [cmd("fl", "Agent fleet", <Server20Regular />, "fleet")] },
    ] },
    { id: "admin", label: "Admin", groups: [
      { label: "Access", commands: [cmd("ad", "Users, keys & audit", <Settings20Regular />, "admin")] },
    ] },
    { id: "help", label: "Help", groups: [
      { label: "Docs", commands: [cmd("hp", "User manual", <QuestionCircle20Regular />, "help")] },
    ] },
  ];

  return (
    <FluentProvider theme={theme === "dark" ? webDarkTheme : webLightTheme} className={styles.root}>
      <NotifyContext.Provider value={notify}>
        <Toaster toasterId={toasterId} position="top-end" />
        <header className={styles.header}>
          <span className={styles.brand}>Sentinel Runtime</span>
          <Caption1 className={styles.sub}>Incident-Response Platform</Caption1>
          <span className={styles.spacer} />
          <div className={styles.controls}>
            {showFilter && (
              <Input ref={filterRef} contentBefore={<Search20Regular />} placeholder="Filter (press /)"
                value={filter} onChange={(_, d) => setFilter(d.value)} onKeyDown={(e) => e.key === "Escape" && setFilter("")} />
            )}
            <input ref={fileRef} type="file" accept="application/json,.json" onChange={onFile} style={{ display: "none" }} />
            <Tooltip content={theme === "dark" ? "Switch to light mode" : "Switch to dark mode"} relationship="label">
              <Button appearance="subtle" icon={theme === "dark" ? <WeatherSunny20Regular /> : <WeatherMoon20Regular />}
                onClick={() => setTheme((t) => (t === "dark" ? "light" : "dark"))} />
            </Tooltip>
          </div>
        </header>

        <Ribbon tabs={tabs} activeTabId={ribbonTab} onActiveTab={(id) => {
          setRibbonTab(id);
          // Navigate to the tab's first screen command (commands with an `active` flag);
          // action-only commands (Analyze/Open/Load) don't navigate.
          const screen = tabs.find((x) => x.id === id)?.groups.flatMap((g) => g.commands).find((c) => "active" in c);
          screen?.onClick();
        }} />

        <main className={styles.content}>
          {view === "overview" && <Home findings={findings} source={source} onNavigate={(v) => go(v as View)} onOpenReport={() => fileRef.current?.click()} onLoadSample={loadSample} onOpenCve={openCve} onFindings={onFindings} />}
          {view === "vulns" && <Vulnerabilities findings={shown} active={active} onActivate={setActive} />}
          {view === "forensics" && <MemoryForensics recovered={recovered} source={source} onFindings={onFindings} />}
          {view === "sbom" && <RuntimeSBOM findings={findings} onOpenCve={openCve} />}
          {view === "reach" && <Reachability findings={findings} onOpenCve={openCve} />}
          {view === "graph" && <AttackGraph findings={shown} active={active} />}
          {view === "containers" && <ContainerAwareness findings={findings} onOpenCve={openCve} />}
          {view === "exploit" && <ExploitPrediction findings={findings} onOpenCve={openCve} />}
          {view === "timeline" && <Timeline />}
          {view === "reports" && <Reports findings={findings} source={source} />}
          {view === "fleet" && <Fleet />}
          {view === "investigate" && <Investigate />}
          {view === "admin" && <Admin />}
          {view === "help" && <Help />}
        </main>

        <footer className={styles.status}>
          <Caption1>Ready</Caption1>
          {(view === "overview" || view === "vulns" || view === "graph" || view === "sbom" || view === "reach" || view === "exploit") && (
            <Caption1><span className={styles.num}>{shown.length}</span> shown · <span className={styles.num}>{reachable}</span> reachable</Caption1>
          )}
        </footer>

        <AnalyzeDialog open={analyzeOpen} onOpenChange={setAnalyzeOpen} onFindings={onFindings} />
      </NotifyContext.Provider>
    </FluentProvider>
  );
}
