import { useEffect, useMemo, useRef, useState } from "react";
import {
  FluentProvider, webLightTheme, webDarkTheme, makeStyles, tokens, shorthands,
  Tab, TabList, Button, Input, Caption1, Tooltip, SelectTabEventHandler,
  Toaster, useToastController, useId, Toast, ToastTitle, ToastBody,
} from "@fluentui/react-components";
import { NotifyContext, Notify } from "./toast";
import {
  GridDots20Regular, ShieldError20Regular, Share20Regular, DocumentTable20Regular,
  Server20Regular, Search20Regular, QuestionCircle20Regular, Clock20Regular,
  WeatherMoon20Regular, WeatherSunny20Regular, DocumentArrowUp20Regular,
} from "@fluentui/react-icons";
import { Finding, SAMPLE } from "./data";
import { Home } from "./components/Home";
import { Vulnerabilities } from "./components/Vulnerabilities";
import { AttackGraph } from "./components/AttackGraph";
import { Reports } from "./components/Reports";
import { Fleet } from "./components/Fleet";
import { Investigate } from "./components/Investigate";
import { Timeline } from "./components/Timeline";
import { Help } from "./components/Help";

type View = "overview" | "vulns" | "graph" | "timeline" | "reports" | "fleet" | "investigate" | "help";

const useStyles = makeStyles({
  root: { display: "flex", flexDirection: "column", height: "100svh", backgroundColor: tokens.colorNeutralBackground2 },
  header: {
    display: "flex", alignItems: "center", gap: tokens.spacingHorizontalM,
    ...shorthands.padding(tokens.spacingVerticalS, tokens.spacingHorizontalL),
    backgroundColor: tokens.colorNeutralBackground1,
    ...shorthands.borderBottom("1px", "solid", tokens.colorNeutralStroke2),
    ...shorthands.borderTop("3px", "solid", tokens.colorBrandStroke1),
  },
  brand: { fontWeight: tokens.fontWeightBold, fontSize: tokens.fontSizeBase500 },
  sub: { color: tokens.colorNeutralForeground3 },
  spacer: { flex: 1 },
  controls: { display: "flex", alignItems: "center", gap: tokens.spacingHorizontalS, flexWrap: "wrap", justifyContent: "flex-end" },
  body: { display: "flex", flex: 1, minHeight: 0 },
  nav: {
    flex: "0 0 208px", ...shorthands.padding(tokens.spacingVerticalM, tokens.spacingHorizontalS),
    backgroundColor: tokens.colorNeutralBackground1, ...shorthands.borderRight("1px", "solid", tokens.colorNeutralStroke2),
  },
  content: { flex: 1, minWidth: 0, overflowY: "auto", ...shorthands.padding(tokens.spacingVerticalL, tokens.spacingHorizontalXL) },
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

const NAV: [View, string, JSX.Element][] = [
  ["overview", "Home", <GridDots20Regular />],
  ["vulns", "Vulnerabilities", <ShieldError20Regular />],
  ["graph", "Attack graph", <Share20Regular />],
  ["timeline", "Timeline", <Clock20Regular />],
  ["reports", "Reports", <DocumentTable20Regular />],
  ["fleet", "Fleet", <Server20Regular />],
  ["investigate", "Investigate", <Search20Regular />],
  ["help", "Help", <QuestionCircle20Regular />],
];

export function App() {
  const styles = useStyles();
  const [view, setView] = useState<View>("overview");
  const [findings, setFindings] = useState<Finding[]>(SAMPLE);
  const [active, setActive] = useState<string | null>(null);
  const [source, setSource] = useState("Sample data");
  const [filter, setFilter] = useState("");
  const [theme, setTheme] = useState(() => localStorage.getItem("sentinel.theme") || "light");
  const fileRef = useRef<HTMLInputElement>(null);
  const filterRef = useRef<HTMLInputElement>(null);

  const toasterId = useId("toaster");
  const { dispatchToast } = useToastController(toasterId);
  const notify: Notify = ({ title, body, intent = "info" }) =>
    dispatchToast(
      <Toast>
        <ToastTitle>{title}</ToastTitle>
        {body && <ToastBody>{body}</ToastBody>}
      </Toast>,
      { intent },
    );

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme); // keeps the SVG graph in sync
    localStorage.setItem("sentinel.theme", theme);
  }, [theme]);

  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      const tag = (e.target as HTMLElement).tagName;
      if (e.key === "/" && tag !== "INPUT" && tag !== "TEXTAREA") {
        e.preventDefault(); setView("vulns"); setTimeout(() => filterRef.current?.focus(), 0);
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
        setFindings(data as Finding[]); setSource(file.name); setActive(null);
      } catch { alert("This file could not be opened as an analysis report."); }
    });
  }

  const shown = useMemo(() => (filter ? findings.filter((f) => matches(f, filter)) : findings), [findings, filter]);
  const reachable = shown.filter((f) => f.reachable === true).length;
  const showFilter = view === "vulns" || view === "graph";

  const openCve = (cve: string) => { setActive(cve); setView("vulns"); };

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
              value={filter} onChange={(_, d) => setFilter(d.value)}
              onKeyDown={(e) => e.key === "Escape" && setFilter("")} />
          )}
          <Button icon={<DocumentArrowUp20Regular />} onClick={() => fileRef.current?.click()}>Open report</Button>
          <input ref={fileRef} type="file" accept="application/json,.json" onChange={onFile} style={{ display: "none" }} />
          <Tooltip content={theme === "dark" ? "Switch to light mode" : "Switch to dark mode"} relationship="label">
            <Button appearance="subtle" icon={theme === "dark" ? <WeatherSunny20Regular /> : <WeatherMoon20Regular />}
              onClick={() => setTheme((t) => (t === "dark" ? "light" : "dark"))} />
          </Tooltip>
        </div>
      </header>

      <div className={styles.body}>
        <nav className={styles.nav}>
          <TabList vertical size="large" selectedValue={view} onTabSelect={((_, d) => setView(d.value as View)) as SelectTabEventHandler}>
            {NAV.map(([v, label, icon]) => <Tab key={v} value={v} icon={icon}>{label}</Tab>)}
          </TabList>
        </nav>

        <main className={styles.content}>
          {view === "overview" && (
            <Home
              findings={findings}
              source={source}
              onNavigate={(v) => setView(v as View)}
              onOpenReport={() => fileRef.current?.click()}
              onLoadSample={() => { setFindings(SAMPLE); setSource("Sample data"); setActive(null); }}
              onOpenCve={openCve}
              onFindings={(f, name) => { setFindings(f); setSource(name); setActive(null); setView("vulns"); }}
            />
          )}
          {view === "vulns" && <Vulnerabilities findings={shown} active={active} onActivate={setActive} />}
          {view === "graph" && <AttackGraph findings={shown} active={active} />}
          {view === "timeline" && <Timeline />}
          {view === "reports" && <Reports findings={findings} source={source} />}
          {view === "fleet" && <Fleet />}
          {view === "investigate" && <Investigate />}
          {view === "help" && <Help />}
        </main>
      </div>

      <footer className={styles.status}>
        <Caption1>Ready</Caption1>
        {(view === "overview" || view === "vulns" || view === "graph") && (
          <Caption1><span className={styles.num}>{shown.length}</span> shown · <span className={styles.num}>{reachable}</span> reachable</Caption1>
        )}
      </footer>
      </NotifyContext.Provider>
    </FluentProvider>
  );
}
