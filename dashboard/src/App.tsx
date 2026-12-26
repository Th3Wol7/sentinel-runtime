import { useRef, useState } from "react";
import { Finding, SAMPLE } from "./data";
import { Findings } from "./components/Findings";
import { AttackGraph } from "./components/AttackGraph";

export function App() {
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
        <button className="btn" onClick={() => fileRef.current?.click()}>
          Open report
        </button>
        <input
          ref={fileRef}
          type="file"
          accept="application/json,.json"
          onChange={onFile}
          style={{ display: "none" }}
        />
        <span className="source small">Source:&nbsp;{source}</span>
      </div>

      <main className="workspace">
        <section className="groupbox" aria-label="Detected vulnerabilities">
          <div className="gb-head">Detected Vulnerabilities</div>
          <div className="gb-body">
            <Findings findings={findings} active={active} onActivate={setActive} />
          </div>
        </section>

        <section className="groupbox" aria-label="Component relationships">
          <div className="gb-head">Component Relationships</div>
          <div className="gb-body">
            <p className="gb-note small">
              Select a vulnerability to trace how it can be reached.
            </p>
            <AttackGraph findings={findings} active={active} />
          </div>
        </section>
      </main>

      <footer className="statusbar small">
        <span>Ready</span>
        <span className="status-right">
          <span className="num">{findings.length}</span>&nbsp;vulnerabilities&nbsp;&nbsp;·&nbsp;&nbsp;
          <span className="num">{reachable}</span>&nbsp;reachable
        </span>
      </footer>
    </div>
  );
}
