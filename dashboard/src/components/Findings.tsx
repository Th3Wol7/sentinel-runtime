import { Finding, activityLabel, reachLabel, reachSentence, urgency } from "../data";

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
    <div className="list" role="list">
      <div className="list-head" aria-hidden="true">
        <span>Severity</span>
        <span>Component</span>
        <span>Status</span>
        <span className="right">Risk</span>
      </div>

      {ranked.map((f) => {
        const isActive = active === f.cve;
        const level = urgency(f.risk);
        return (
          <button
            key={f.cve}
            className="vrow"
            role="listitem"
            aria-pressed={isActive}
            onMouseEnter={() => onActivate(f.cve)}
            onFocus={() => onActivate(f.cve)}
            onMouseLeave={() => onActivate(null)}
            onBlur={() => onActivate(null)}
            onClick={() => onActivate(isActive ? null : f.cve)}
          >
            <span className="sev">
              <span className={`sev-dot lvl-${level.toLowerCase()}`} aria-hidden="true" />
              <span className="sev-word">{level}</span>
            </span>

            <span className="comp">
              <span className="comp-name">{f.distribution}</span>
              <span className="comp-ver num">version {f.version}</span>
              <span className="comp-reach small">{reachSentence(f)}</span>
            </span>

            <span className="stat small">
              <span>{activityLabel(f)}</span>
              <span className="stat-reach">{reachLabel(f)}</span>
            </span>

            <span className="risk num">{f.risk}</span>
          </button>
        );
      })}
    </div>
  );
}
