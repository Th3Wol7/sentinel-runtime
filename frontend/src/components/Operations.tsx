import { useEffect, useState } from "react";
import { Button, Card, Field, Select, Subtitle2, Text } from "@fluentui/react-components";
import { compareReports, setPolicy, timelineFor } from "../api";
import type { Agent, Conn, ReportSummary } from "../api";

function record(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

function label(value: unknown) {
  if (!record(value) || typeof value.name !== "string") throw Error("Invalid component");
  return [value.ecosystem, value.name, value.version].filter(Boolean).join(" ");
}

function activity(value: unknown) {
  if (!record(value)) throw Error("Invalid activity");
  const states = [value.loaded && "loaded", value.executed && "executed",
    Array.isArray(value.dynamic_imports) && value.dynamic_imports.join(", ")].filter(Boolean);
  return states.join(" / ") || "no activity observed";
}

function changes(data: unknown) {
  if (!record(data) || !Array.isArray(data.added) || !Array.isArray(data.removed) ||
      !Array.isArray(data.changed)) throw Error("Invalid comparison");
  return [
    ...data.added.map(item => "Added · " + label(item)),
    ...data.removed.map(item => "Absent in current inventory · " + label(item)),
    ...data.changed.map(item => label(item.after) + " · " + activity(item.before) + " → " + activity(item.after)),
  ];
}

export function Changes({ conn, reports, current }: { conn: Conn; reports: ReportSummary[]; current: string }) {
  const [before, select] = useState("");
  const [rows, setRows] = useState<string[]>([]);
  useEffect(() => {
    let active = true;
    if (before) compareReports(conn, before, current).then(changes)
      .then(result => { if (active) setRows(result.length ? result : ["No inventory changes."]); })
      .catch(() => { if (active) setRows(["Comparison unavailable. Choose two inventory reports."]); });
    return () => { active = false; };
  }, [conn, before, current]);
  return <Card style={{ marginBottom: 12 }}>
    <Field label="Compare current inventory with">
      <Select value={before} onChange={e => { select(e.target.value); setRows([]); }}>
        <option value="">Choose baseline</option>
        {reports.filter(r => r.id !== current).map(r =>
          <option key={r.id} value={r.id}>{r.name} · {new Date(r.ts * 1000).toLocaleString()}</option>)}
      </Select>
    </Field>
    {before && <div role="status" style={{ maxHeight: 240, overflow: "auto" }}>
      {rows.length ? rows.map((row, i) => <div key={i}>{row}</div>) : "Comparing…"}
    </div>}
  </Card>;
}

function events(data: unknown) {
  if (!record(data) || !Array.isArray(data.events)) throw Error("Invalid timeline");
  return data.events.map(event => {
    if (!record(event) || !record(event.target) || !Array.isArray(event.loaded) ||
        !Array.isArray(event.no_longer_loaded)) throw Error("Invalid observation");
    return {
      id: String(event.capture_id),
      title: [event.timestamp, event.target.process, "PID " + event.target.pid,
        event.instance_changed && "Different process instance", event.container_changed && "Different container"]
        .filter(Boolean).join(" · "),
      loaded: event.loaded.join(", "), absent: event.no_longer_loaded.join(", "), hash: String(event.artifact),
    };
  }).reverse();
}

export function WorkloadHistory({ conn, agent }: { conn: Conn; agent: Agent }) {
  const [entries, show] = useState<ReturnType<typeof events>>([]);
  const [status, setStatus] = useState("");
  const [policy, feedback] = useState("");
  const [busy, setBusy] = useState(false);
  async function load() {
    setBusy(true);
    show([]);
    setStatus("Loading observations…");
    try {
      const rows = events(await timelineFor(conn, agent.id));
      show(rows);
      setStatus(rows.length ? "Latest 100 captures, ordered by acquisition time." : "No dated captures yet.");
    } catch { setStatus("Timeline unavailable. Try again."); }
    finally { setBusy(false); }
  }
  return <>
    <Subtitle2>Collection · {agent.status}</Subtitle2>
    {conn.role === "admin" && <form key={JSON.stringify(agent.config)} onSubmit={async e => {
      e.preventDefault();
      const fields = new FormData(e.currentTarget);
      try {
        await setPolicy(conn, agent.id, fields.has("paused"), Number(fields.get("interval")) || undefined);
        feedback("Saved. The agent reads this policy on its next heartbeat.");
      } catch { feedback("Could not save policy."); }
    }}>
      <label>Scan interval in seconds <input name="interval" type="number" min="1" max="86400"
        placeholder="Agent default" defaultValue={String(agent.config.scan_interval ?? "")} /></label>
      <label><input type="checkbox" name="paused" defaultChecked={agent.config.paused === true} /> Pause collection</label>
      <Button size="small" type="submit">Save policy</Button>
      <div role="status">{policy}</div>
    </form>}
    <Button disabled={busy} onClick={load}>Load workload timeline</Button>
    <Text role="status">{status}</Text>
    <div style={{ maxHeight: 280, overflow: "auto", overflowWrap: "anywhere" }}>
      {entries.map(e => <details key={e.id}>
        <summary>{e.title}</summary>
        <div>First or newly observed · {e.loaded || "None"}</div>
        <div>No longer observed · {e.absent || "None"}</div>
        <code>{e.hash}</code>
      </details>)}
    </div>
  </>;
}
