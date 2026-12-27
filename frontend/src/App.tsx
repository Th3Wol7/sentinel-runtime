import { useEffect, useMemo, useRef, useState } from "react";
import { Finding, SAMPLE } from "./data";
import { Findings } from "./components/Findings";
import { AttackGraph } from "./components/AttackGraph";
import { Fleet } from "./components/Fleet";
import { Investigate } from "./components/Investigate";

type View = "analysis" | "fleet" | "investigate";

const VIEWS_KEY = "sentinel.savedViews";
const loadViews = (): Record<string, string> => {
  try {
    return JSON.parse(localStorage.getItem(VIEWS_KEY) || "{}");
  } catch {
    return {};
  }
};

// Dashboard customization: order + visibility of the analysis panels, persisted.
type PanelId = "findings" | "graph";
const PANELS_KEY = "sentinel.panels";
const PANEL_TITLES: Record<PanelId, string> = {
  findings: "Detected Vulnerabilities",
  graph: "Component Relationships",
};
type PanelState = { order: PanelId[]; hidden: Record<string, boolean> };
const loadPanels = (): PanelState => {
  try {
    const p = JSON.parse(localStorage.getItem(PANELS_KEY) || "null");
    if (p && Array.isArray(p.order)) {
      // keep only known ids, and append any new ones so upgrades don't drop panels
      const order = (p.order as PanelId[]).filter((id) => id in PANEL_TITLES);
      for (const id of Object.keys(PANEL_TITLES) as PanelId[]) if (!order.includes(id)) order.push(id);
      return { order, hidden: p.hidden || {} };
    }
  } catch {
    /* fall through to default */
  }
  return { order: ["findings", "graph"], hidden: {} };
};

function matches(f: Finding, q: string): boolean {
  const s = q.toLowerCase();
  return (
    f.distribution.toLowerCase().includes(s) ||
    f.cve.toLowerCase().includes(s) ||
    f.version.toLowerCase().includes(s)
  );
}

export function App() {
  const [view, setView] = useState<View>("analysis");
  const [findings, setFindings] = useState<Finding[]>(SAMPLE);
  const [active, setActive] = useState<string | null>(null);
  const [source, setSource] = useState("Sample data");
  const [filter, setFilter] = useState("");
  const [savedViews, setSavedViews] = useState<Record<string, string>>(loadViews);
  const [theme, setTheme] = useState(() => localStorage.getItem("sentinel.theme") || "light");
  const [panels, setPanels] = useState<PanelState>(loadPanels);
  const fileRef = useRef<HTMLInputElement>(null);
  const filterRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("sentinel.theme", theme);
  }, [theme]);

  useEffect(() => {
    localStorage.setItem(PANELS_KEY, JSON.stringify(panels));
  }, [panels]);

  function movePanel(id: PanelId, dir: -1 | 1) {
    setPanels((p) => {
      const order = [...p.order];
      const i = order.indexOf(id);
      const j = i + dir;
      if (i < 0 || j < 0 || j >= order.length) return p;
      [order[i], order[j]] = [order[j], order[i]];
      return { ...p, order };
    });
  }
  const togglePanel = (id: PanelId) =>
    setPanels((p) => ({ ...p, hidden: { ...p.hidden, [id]: !p.hidden[id] } }));

  // Keyboard shortcuts: 1/2/3 switch tabs, "/" focuses the filter.
  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      const tag = (e.target as HTMLElement).tagName;
      const typing = tag === "INPUT" || tag === "SELECT" || tag === "TEXTAREA";
      if (e.key === "/" && !typing) {
        e.preventDefault();
        setView("analysis");
        setTimeout(() => filterRef.current?.focus(), 0);
        return;
      }
      if (typing) return;
      if (e.key === "1") setView("analysis");
      if (e.key === "2") setView("fleet");
      if (e.key === "3") setView("investigate");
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
        if (!Array.isArray(data) || !data.every((d) => d && typeof d.cve === "string")) {
          throw new Error("This file is not a valid analysis report.");
        }
        setFindings(data as Finding[]);
        setSource(file.name);
        setActive(null);
      } catch {
        alert("This file could not be opened as an analysis report.");
      }
    });
  }

  function saveView() {
    const name = window.prompt("Name this filter:");
    if (!name) return;
    const next = { ...savedViews, [name]: filter };
    setSavedViews(next);
    localStorage.setItem(VIEWS_KEY, JSON.stringify(next));
  }

  const shown = useMemo(() => (filter ? findings.filter((f) => matches(f, filter)) : findings), [findings, filter]);
  const reachable = shown.filter((f) => f.reachable === true).length;

  return (
    <div className="app">
      <header className="titlebar">
        <div className="brand">Sentinel Runtime</div>
        <div className="subtitle">Runtime Supply-Chain Analysis</div>
        <button className="btn btn-sm theme-toggle" onClick={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}>
          {theme === "dark" ? "Light mode" : "Dark mode"}
        </button>
      </header>

      <div className="commandbar">
        <nav className="tabs" aria-label="Views">
          <button className={`tab ${view === "analysis" ? "on" : ""}`} aria-pressed={view === "analysis"} onClick={() => setView("analysis")}>
            Analysis
          </button>
          <button className={`tab ${view === "fleet" ? "on" : ""}`} aria-pressed={view === "fleet"} onClick={() => setView("fleet")}>
            Fleet
          </button>
          <button className={`tab ${view === "investigate" ? "on" : ""}`} aria-pressed={view === "investigate"} onClick={() => setView("investigate")}>
            Investigate
          </button>
        </nav>

        {view === "analysis" && (
          <span className="cmd-right">
            <input
              ref={filterRef}
              className="input filter-input"
              placeholder="Filter  (press /)"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
              onKeyDown={(e) => e.key === "Escape" && setFilter("")}
            />
            <select
              className="input"
              value=""
              onChange={(e) => e.target.value && setFilter(savedViews[e.target.value])}
              title="Saved filters"
            >
              <option value="">Saved…</option>
              {Object.keys(savedViews).map((n) => (
                <option key={n} value={n}>
                  {n}
                </option>
              ))}
            </select>
            <button className="btn btn-sm" onClick={saveView} disabled={!filter}>
              Save
            </button>
            <button className="btn" onClick={() => fileRef.current?.click()}>
              Open report
            </button>
            <input ref={fileRef} type="file" accept="application/json,.json" onChange={onFile} style={{ display: "none" }} />
            {panels.order.some((id) => panels.hidden[id]) && (
              <select
                className="input"
                value=""
                onChange={(e) => e.target.value && togglePanel(e.target.value as PanelId)}
                title="Show a hidden panel"
              >
                <option value="">Add panel…</option>
                {panels.order
                  .filter((id) => panels.hidden[id])
                  .map((id) => (
                    <option key={id} value={id}>
                      {PANEL_TITLES[id]}
                    </option>
                  ))}
              </select>
            )}
            <span className="source small">Source:&nbsp;{source}</span>
          </span>
        )}
      </div>

      <main className="workspace">
        {view === "analysis" ? (
          panels.order
            .filter((id) => !panels.hidden[id])
            .map((id) => (
              <section className="groupbox" key={id} aria-label={PANEL_TITLES[id]}>
                <div className="gb-head">
                  {PANEL_TITLES[id]}
                  <span className="gb-tools">
                    <button className="gb-tool" title="Move up" onClick={() => movePanel(id, -1)}>↑</button>
                    <button className="gb-tool" title="Move down" onClick={() => movePanel(id, 1)}>↓</button>
                    <button className="gb-tool" title="Hide panel" onClick={() => togglePanel(id)}>×</button>
                  </span>
                </div>
                <div className="gb-body">
                  {id === "findings" ? (
                    <Findings findings={shown} active={active} onActivate={setActive} />
                  ) : (
                    <>
                      <p className="gb-note small">Scroll to zoom, drag to pan. Select a vulnerability to trace it.</p>
                      <AttackGraph findings={shown} active={active} />
                    </>
                  )}
                </div>
              </section>
            ))
        ) : view === "fleet" ? (
          <Fleet />
        ) : (
          <Investigate />
        )}
      </main>

      <footer className="statusbar small">
        <span>Ready</span>
        <span className="status-right">
          {view === "analysis" ? (
            <>
              <span className="num">{shown.length}</span>&nbsp;shown&nbsp;&nbsp;·&nbsp;&nbsp;
              <span className="num">{reachable}</span>&nbsp;reachable
            </>
          ) : view === "fleet" ? (
            <>Agent fleet</>
          ) : (
            <>Incident investigation</>
          )}
        </span>
      </footer>
    </div>
  );
}
