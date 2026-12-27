import { useMemo, useRef, useState } from "react";
import {
  makeStyles, tokens, shorthands,
  Card, Button, Dropdown, Option, Badge, Text, Title2, Body1, Caption1, InfoLabel, mergeClasses,
} from "@fluentui/react-components";
import {
  Person20Regular, Play20Regular, Stop20Regular, BookDatabase20Regular, ArrowImport20Regular,
  DocumentArrowUp16Regular, GlobeArrowUp20Regular, Warning20Filled, ArrowUp20Filled, QuestionCircle20Regular,
} from "@fluentui/react-icons";
import { TimelineEvent, SAMPLE_EVENTS, eventLabel, formatTime, SUSPICIOUS } from "../timeline";

const ICONS: Record<string, JSX.Element> = {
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
});

export function Timeline() {
  const styles = useStyles();
  const [events, setEvents] = useState<TimelineEvent[]>(SAMPLE_EVENTS);
  const [source, setSource] = useState("Sample incident");
  const [filter, setFilter] = useState<string>("");
  const fileRef = useRef<HTMLInputElement>(null);

  const ordered = useMemo(() =>
    [...events].filter((e) => !filter || e.kind === filter).sort((a, b) => a.ts - b.ts), [events, filter]);

  const kinds = useMemo(() => Array.from(new Set(events.map((e) => e.kind))), [events]);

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
      <div className={styles.head}>
        <div>
          <Title2 block>Incident timeline</Title2>
          <Caption1 className={styles.dim}>Reconstructed from snapshots and audit logs · {source}</Caption1>
        </div>
        <div className={styles.controls}>
          <InfoLabel info="Filter the timeline to a single kind of event." size="small" />
          <Dropdown placeholder="All events" value={filter ? eventLabel(filter) : "All events"} selectedOptions={[filter]} onOptionSelect={(_, d) => setFilter(d.optionValue ?? "")} style={{ minWidth: 170 }}>
            <Option value="">All events</Option>
            {kinds.map((k) => <Option key={k} value={k}>{eventLabel(k)}</Option>)}
          </Dropdown>
          <Button icon={<ArrowImport20Regular />} onClick={() => fileRef.current?.click()}>Load events</Button>
          <input ref={fileRef} type="file" accept="application/json,.json" onChange={onFile} style={{ display: "none" }} />
        </div>
      </div>

      {ordered.length === 0 ? (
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
