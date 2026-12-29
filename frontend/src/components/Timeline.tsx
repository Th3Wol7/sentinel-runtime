import { useMemo, useRef, useState } from "react";
import {
  makeStyles, tokens, shorthands,
  Card, Button, Dropdown, Option, Badge, Text, Body1, Caption1, InfoLabel, mergeClasses, TabList, Tab,
} from "@fluentui/react-components";
import {
  Person20Regular, Play20Regular, Stop20Regular, BookDatabase20Regular, ArrowImport20Regular,
  DocumentArrowUp16Regular, GlobeArrowUp20Regular, Warning20Filled, ArrowUp20Filled, QuestionCircle20Regular,
} from "@fluentui/react-icons";
import { caseHistory, type Conn } from "../api";
import { TimelineEvent, SAMPLE_EVENTS, eventLabel, formatTime, SUSPICIOUS } from "../timeline";

const ICONS: Record<string, React.JSX.Element> = {
  user_login: <Person20Regular />, process_created: <Play20Regular />, process_terminated: <Stop20Regular />,
  library_loaded: <BookDatabase20Regular />, module_injected: <ArrowImport20Regular />,
  file_opened: <DocumentArrowUp16Regular />, network_connection: <GlobeArrowUp20Regular />,
  privilege_escalation: <ArrowUp20Filled />,
};

const useStyles = makeStyles({
  head: { display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: tokens.spacingHorizontalM, marginBottom: tokens.spacingVerticalL },
  controls: { display: "flex", gap: tokens.spacingHorizontalS, alignItems: "center", flexWrap: "wrap" },
  list: { position: "relative", marginLeft: tokens.spacingHorizontalM },
  row: { display: "grid", gridTemplateColumns: "28px 1fr", columnGap: tokens.spacingHorizontalL, position: "relative", paddingBottom: tokens.spacingVerticalL },
  rail: { position: "absolute", left: "13px", top: "26px", bottom: "-6px", width: "2px", backgroundColor: tokens.colorNeutralStroke2 },
  dot: {
    width: "28px", height: "28px", borderRadius: tokens.borderRadiusCircular, display: "flex", alignItems: "center", justifyContent: "center",
    backgroundColor: tokens.colorNeutralBackground3, color: tokens.colorNeutralForeground2, zIndex: 1,
  },
  dotBad: { backgroundColor: tokens.colorPaletteRedBackground2, color: tokens.colorPaletteRedForeground1 },
  body: { paddingTop: "2px" },
  meta: { display: "flex", alignItems: "center", gap: tokens.spacingHorizontalS, flexWrap: "wrap" },
  detail: { fontFamily: tokens.fontFamilyMonospace, fontSize: tokens.fontSizeBase200, fontVariantNumeric: "slashed-zero", color: tokens.colorNeutralForeground2, marginTop: tokens.spacingVerticalXS, wordBreak: "break-all" },
  dim: { color: tokens.colorNeutralForeground3 },
  empty: { ...shorthands.padding(tokens.spacingVerticalXXL, tokens.spacingHorizontalL), textAlign: "center" },
  treeRow: { display: "flex", alignItems: "center", gap: tokens.spacingHorizontalS, ...shorthands.padding(tokens.spacingVerticalS, "0"), ...shorthands.borderBottom("1px", "solid", tokens.colorNeutralStroke2) },
  treeIcon: { color: tokens.colorNeutralForeground3, display: "flex", flex: "none" },
});

// A process is encoded in events as subject "pid:name" with detail "ppid=N"
// (on process_created). Derive the parent/child tree and per-process activity.
type Proc = { pid: number; name: string; ppid?: number; events: number; suspicious: boolean };
function parseProc(subject: string): { pid: number; name: string } | null {
  const m = /^(\d+):(.+)$/.exec(subject);
  return m ? { pid: Number(m[1]), name: m[2] } : null;
}
function buildTree(events: TimelineEvent[]): { roots: Proc[]; children: Map<number, Proc[]> } {
  const procs = new Map<number, Proc>();
  for (const e of events) {
    if (e.kind !== "process_created") continue;
    const p = parseProc(e.subject); if (!p) continue;
    const pp = e.detail?.match(/ppid=(\d+)/);
    procs.set(p.pid, { pid: p.pid, name: p.name, ppid: pp ? Number(pp[1]) : undefined, events: 0, suspicious: false });
  }
  for (const e of events) {
    const p = parseProc(e.subject); if (!p) continue;
    const proc = procs.get(p.pid); if (!proc) continue;
    proc.events++;
    if (SUSPICIOUS.has(e.kind)) proc.suspicious = true;
  }
  const children = new Map<number, Proc[]>();
  const roots: Proc[] = [];
  for (const proc of procs.values()) {
    if (proc.ppid != null && procs.has(proc.ppid)) {
      const list = children.get(proc.ppid) ?? [];
      list.push(proc); children.set(proc.ppid, list);
    } else roots.push(proc);
  }
  return { roots, children };
}

export function Timeline({ conn }: { conn: Conn | null }) {
  const [caseId, setCaseId] = useState("default");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const styles = useStyles();
  const [events, setEvents] = useState<TimelineEvent[]>([]);
  const [source, setSource] = useState("No data");
  const [filter, setFilter] = useState<string>("");
  const [view, setView] = useState<"events" | "tree">("events");
  const fileRef = useRef<HTMLInputElement>(null);

  const ordered = useMemo(() =>
    [...events].filter((e) => !filter || e.kind === filter).sort((a, b) => a.ts - b.ts), [events, filter]);

  const kinds = useMemo(() => Array.from(new Set(events.map((e) => e.kind))), [events]);
  const tree = useMemo(() => buildTree(events), [events]);

  const renderNode = (p: Proc, depth: number): React.JSX.Element => (
    <div key={p.pid}>
      <div className={styles.treeRow} style={{ paddingLeft: depth * 22 }}>
        <span className={styles.treeIcon}><Play20Regular /></span>
        <Text weight="semibold">{p.name}</Text>
        <Caption1 className={styles.dim}>pid {p.pid} · {p.events} event{p.events === 1 ? "" : "s"}</Caption1>
        {p.suspicious && <Badge appearance="filled" color="danger">Suspicious activity</Badge>}
      </div>
      {(tree.children.get(p.pid) ?? []).map((c) => renderNode(c, depth + 1))}
    </div>
  );

  function onFile(e: React.ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0];
    if (!f) return;
    f.text().then((txt) => {
      try {
        const data = JSON.parse(txt);
        const arr = (Array.isArray(data) ? data : data.events) as TimelineEvent[];
        if (!Array.isArray(arr) || !arr.every((x) => x && typeof x.kind === "string" && typeof x.ts === "number")) throw new Error("bad");
        setEvents(arr); setSource(f.name); setFilter("");
      } catch { alert("This file could not be read as a timeline (expected a list of events with ts and kind)."); }
    });
  }

  return (
    <Card>
      {conn && <form className={styles.controls} onSubmit={async e => {
        e.preventDefault();
        setLoading(true);
        setError("");
        try {
          const id = caseId.trim();
          setEvents(await caseHistory(conn, id));
          setSource("Case " + id + " · recording times");
          setFilter("");
          setView("events");
        } catch { setError("Could not load this case."); }
        finally { setLoading(false); }
      }}>
        <label>Case name <input value={caseId} disabled={loading} onChange={e => setCaseId(e.target.value)} /></label>
        <Button type="submit" disabled={!caseId.trim() || loading}>Load case history</Button>
        {error && <Text role="alert">{error}</Text>}
      </form>}
      <div className={styles.head}>
        <div>
          <TabList selectedValue={view} onTabSelect={(_, d) => setView(d.value as "events" | "tree")} size="small">
            <Tab value="events">Timeline</Tab>
            <Tab value="tree">Process tree</Tab>
          </TabList>
          <Caption1 className={styles.dim}>Event source · {source}</Caption1>
        </div>
        <div className={styles.controls}>
          {view === "events" && (
            <>
              <InfoLabel info="Filter the timeline to a single kind of event." size="small" />
              <Dropdown placeholder="All events" value={filter ? eventLabel(filter) : "All events"} selectedOptions={[filter]} onOptionSelect={(_, d) => setFilter(d.optionValue ?? "")} style={{ minWidth: 170 }}>
                <Option value="">All events</Option>
                {kinds.map((k) => <Option key={k} value={k}>{eventLabel(k)}</Option>)}
              </Dropdown>
            </>
          )}
          <Button icon={<ArrowImport20Regular />} onClick={() => fileRef.current?.click()}>Load events</Button>
          <Button appearance="subtle" onClick={() => { setEvents(SAMPLE_EVENTS); setSource("Sample incident"); setFilter(""); }}>Load sample</Button>
          <input ref={fileRef} type="file" accept="application/json,.json" onChange={onFile} style={{ display: "none" }} />
        </div>
      </div>

      {view === "tree" ? (
        tree.roots.length === 0 ? (
          <div className={styles.empty}><Body1 className={styles.dim}>No process-creation events in this timeline.</Body1></div>
        ) : (
          <div>{tree.roots.map((r) => renderNode(r, 0))}</div>
        )
      ) : ordered.length === 0 ? (
        <div className={styles.empty}>
          <Body1 className={styles.dim}>No events to show. Load a timeline exported by <code>sentinel-timeline</code>, or clear the filter.</Body1>
        </div>
      ) : (
        <div className={styles.list}>
          {ordered.map((e, i) => {
            const bad = SUSPICIOUS.has(e.kind);
            return (
              <div key={i} className={styles.row}>
                {i < ordered.length - 1 && <span className={styles.rail} />}
                <div className={mergeClasses(styles.dot, bad && styles.dotBad)}>
                  {bad ? <Warning20Filled /> : (ICONS[e.kind] ?? <QuestionCircle20Regular />)}
                </div>
                <div className={styles.body}>
                  <div className={styles.meta}>
                    <Text weight="semibold">{eventLabel(e.kind)}</Text>
                    {bad && <Badge appearance="filled" color="danger">Suspicious</Badge>}
                    <Caption1 className={styles.dim}>{formatTime(e.ts)} · {e.host}</Caption1>
                  </div>
                  <Caption1>{e.subject}</Caption1>
                  {e.detail && <div className={styles.detail}>{e.detail}</div>}
                </div>
              </div>
            );
          })}
        </div>
      )}
    </Card>
  );
}
