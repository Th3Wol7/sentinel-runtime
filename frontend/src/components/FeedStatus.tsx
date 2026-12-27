import { useEffect, useState } from "react";
import { makeStyles, tokens, Caption1, Tooltip } from "@fluentui/react-components";
import { fetchFeeds, FeedStatus as FS } from "../api";

const LABELS: [keyof FS, string][] = [["osv", "OSV"], ["epss", "EPSS"], ["kev", "CISA KEV"]];

const useStyles = makeStyles({
  row: { display: "flex", alignItems: "center", gap: tokens.spacingHorizontalM, flexWrap: "wrap" },
  feed: { display: "inline-flex", alignItems: "center", gap: tokens.spacingHorizontalXS },
  dot: { width: "8px", height: "8px", borderRadius: tokens.borderRadiusCircular, flexShrink: 0 },
  dim: { color: tokens.colorNeutralForeground3 },
});

export function FeedStatus() {
  const styles = useStyles();
  const [feeds, setFeeds] = useState<FS | null>(null);
  const [offline, setOffline] = useState(false);

  useEffect(() => {
    let alive = true;
    const probe = () =>
      fetchFeeds()
        .then((f) => { if (alive) { setFeeds(f); setOffline(false); } })
        .catch(() => { if (alive) setOffline(true); });
    probe();
    const id = window.setInterval(probe, 30000); // refresh every 30s
    return () => { alive = false; window.clearInterval(id); };
  }, []);

  if (offline || !feeds) {
    return (
      <div className={styles.row}>
        <Caption1 className={styles.dim}>
          Vuln feeds: {offline ? "offline — using the bundled feed" : "checking…"}
        </Caption1>
      </div>
    );
  }

  return (
    <div className={styles.row}>
      <Caption1 className={styles.dim}>Live vuln feeds:</Caption1>
      {LABELS.map(([key, label]) => (
        <Tooltip key={key} relationship="label" content={`${label} is ${feeds[key] ? "reachable" : "unreachable (bundled feed used)"}`}>
          <span className={styles.feed}>
            <span className={styles.dot} style={{ backgroundColor: feeds[key] ? tokens.colorPaletteGreenBackground3 : tokens.colorNeutralForeground4 }} />
            <Caption1 className={styles.dim}>{label}</Caption1>
          </span>
        </Tooltip>
      ))}
    </div>
  );
}
