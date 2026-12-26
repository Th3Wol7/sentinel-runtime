import { Finding, reachLabel, urgency } from "../data";

export function Findings({
  findings,
  active,
  onActivate,
}: {
  findings: Finding[];
  active: string | null;
  onActivate: (cve: string | null) => void;
}) {
  const ranked = [...findings].sort((a, b) => b.risk - a.risk);

  return (
    <div className="findings">
      {ranked.map((f) => {
        const isActive = active === f.cve;
        return (
          <button
            key={f.cve}
            className="finding"
            aria-pressed={isActive}
            onMouseEnter={() => onActivate(f.cve)}
            onFocus={() => onActivate(f.cve)}
            onMouseLeave={() => onActivate(null)}
            onBlur={() => onActivate(null)}
            onClick={() => onActivate(isActive ? null : f.cve)}
          >
            <div>
              <div>
                <span className="pkg">{f.distribution}</span>{" "}
                <span className="ver num">{f.version}</span>
              </div>
              <div className="cve small num">{f.cve}</div>
              <div className="tags">
                <span className="urg mark">{urgency(f.risk)}</span>
                <span className={`tag ${f.loaded ? "on" : "ghost"}`}>
                  {f.loaded ? "Loaded" : "Not loaded"}
                </span>
                <span
                  className={`tag ${f.reachable === true ? "on" : f.reachable === false ? "" : "ghost"}`}
                >
                  {reachLabel(f)}
                </span>
              </div>
              {f.evidence && (
                <div className="small" style={{ color: "var(--faint)", marginTop: 8 }}>
                  {f.evidence.join("  →  ")}
                </div>
              )}
            </div>
            <div className="score num" title={`runtime risk ${f.risk}`}>
              {f.risk}
            </div>
          </button>
        );
      })}
    </div>
  );
}
