import { useRef, useState } from "react";
import { Finding, SAMPLE } from "./data";
import { Findings } from "./components/Findings";
import { AttackGraph } from "./components/AttackGraph";
import { Fleet } from "./components/Fleet";
import { Investigate } from "./components/Investigate";

type View = "analysis" | "fleet" | "investigate";

export function App() {
  const [view, setView] = useState<View>("analysis");
  const [findings, setFindings] = useState<Finding[]>(SAMPLE);
  const [active, setActive] = useState<string | null>(null);
  const [source, setSource] = useState("Sample data");
  const fileRef = useRef<HTMLInputElement>(null);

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

  const reachable = findings.filter((f) => f.reachable === true).length;

  return (
    <div className="app">
      <header className="titlebar">
        <div className="brand">Sentinel Runtime</div>
        <div className="subtitle">Runtime Supply-Chain Analysis</div>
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
            <button className="btn" onClick={() => fileRef.current?.click()}>
              Open report
            </button>
            <input ref={fileRef} type="file" accept="application/json,.json" onChange={onFile} style={{ display: "none" }} />
            <span className="source small">Source:&nbsp;{source}</span>
          </span>
        )}
      </div>

      <main className="workspace">
        {view === "analysis" ? (
          <>
            <section className="groupbox" aria-label="Detected vulnerabilities">
              <div className="gb-head">Detected Vulnerabilities</div>
              <div className="gb-body">
                <Findings findings={findings} active={active} onActivate={setActive} />
              </div>
            </section>
            <section className="groupbox" aria-label="Component relationships">
              <div className="gb-head">Component Relationships</div>
              <div className="gb-body">
                <p className="gb-note small">Select a vulnerability to trace how it can be reached.</p>
                <AttackGraph findings={findings} active={active} />
              </div>
            </section>
          </>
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
              <span className="num">{findings.length}</span>&nbsp;vulnerabilities&nbsp;&nbsp;·&nbsp;&nbsp;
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
