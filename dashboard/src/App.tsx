import { useRef, useState } from "react";
import { Finding, SAMPLE } from "./data";
import { Findings } from "./components/Findings";
import { AttackGraph } from "./components/AttackGraph";

export function App() {
  const [findings, setFindings] = useState<Finding[]>(SAMPLE);
  const [active, setActive] = useState<string | null>(null);
  const [source, setSource] = useState("sample findings");
  const fileRef = useRef<HTMLInputElement>(null);

  function onFile(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    file.text().then((txt) => {
      try {
        const data = JSON.parse(txt);
        if (!Array.isArray(data) || !data.every((d) => d && typeof d.cve === "string")) {
          throw new Error("expected sentinel-orchestrate --json output (an array of findings)");
        }
        setFindings(data as Finding[]);
        setSource(file.name);
        setActive(null);
      } catch (err) {
        alert(`Could not load: ${(err as Error).message}`);
      }
    });
  }

  const reachable = findings.filter((f) => f.reachable === true).length;

  return (
    <div className="shell">
      <div className="wrap">
        <header className="reveal d1">
          <p className="eyebrow">RUNTIME SUPPLY-CHAIN INTELLIGENCE</p>
          <h1 className="title">Sentinel Runtime</h1>
          <p className="tagline">
            A static SBOM says these libraries exist. This says which ones loaded,
            which are reachable, and which you should actually lose sleep over.
          </p>

          <div className="toolbar">
            <button className="btn" onClick={() => fileRef.current?.click()}>
              Load findings JSON
            </button>
            <input
              ref={fileRef}
              type="file"
              accept="application/json,.json"
              onChange={onFile}
              style={{ display: "none" }}
            />
            <span className="hint small">
              <span className="num">{findings.length}</span> findings ·{" "}
              <span className="num">{reachable}</span> reachable · {source}
            </span>
          </div>
        </header>

        <main className="grid">
          <section className="panel reveal d2" aria-label="Findings">
            <div className="panel-head">
              <span className="panel-title">Findings</span>
              <span className="panel-sub small">by runtime risk</span>
            </div>
            <Findings findings={findings} active={active} onActivate={setActive} />
          </section>

          <section className="panel reveal d3" aria-label="Attack graph">
            <div className="panel-head">
              <span className="panel-title">Attack graph</span>
              <span className="panel-sub small">hover a finding to trace its path</span>
            </div>
            <AttackGraph findings={findings} active={active} />
          </section>
        </main>
      </div>
    </div>
  );
}
