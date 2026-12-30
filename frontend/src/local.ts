import { readAnalysis } from "./api";
import { isRegistration, isRunningList, type Registration, type RunningProcess } from "./registrations";

type Peer = { ip: string; port: number; public: boolean; match: boolean; listed?: string };
export type Task = { pid: number; started: string; name: string; peers: Peer[]; listeners: number[] };
export type Snapshot = { rows: Task[]; skipped: number; network: boolean; at: string; sources: string[]; windows: boolean };
type Package = { id: string; ecosystem: string; name: string; version: string; path: string; copies: number };
export type Scan = { state: string; folder: string; visited: number; skipped: number; count: number; packages: Package[] };

function object(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
function task(row: unknown): row is Task {
  return object(row) && typeof row.pid === "number" && typeof row.started === "string" && typeof row.name === "string"
    && Array.isArray(row.listeners) && row.listeners.every(Number.isInteger)
    && Array.isArray(row.peers) && row.peers.every(p => object(p) && typeof p.ip === "string"
      && typeof p.port === "number" && typeof p.public === "boolean" && typeof p.match === "boolean" && (p.listed === undefined || typeof p.listed === "string"));
}
function component(p: unknown): p is Package {
  return object(p) && typeof p.copies === "number"
    && [p.id, p.ecosystem, p.name, p.version, p.path].every(v => typeof v === "string");
}

export async function post(token: string, route: string, body: object) {
  const response = await fetch("/v1/local/" + route, {
    method: "POST", redirect: "error", headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const result: unknown = await response.json();
  if (!object(result)) throw new Error("Invalid local response");
  if (!response.ok) throw new Error(typeof result.error === "string" ? result.error : "Local request failed");
  return result;
}

export async function snapshot(token: string, watch: string, reputation: boolean): Promise<Snapshot> {
  const { rows, skipped, network, at, sources = [], windows } = await post(token, "processes", { watch, reputation });
  if (!Array.isArray(rows) || !rows.every(task) || typeof skipped !== "number"
    || typeof network !== "boolean" || typeof at !== "string") throw new Error("Invalid process snapshot");
  if (!Array.isArray(sources) || typeof windows !== "boolean") throw new Error("Invalid local capabilities");
  const labels = sources.map(source => {
    if (!object(source) || typeof source.published !== "string" || typeof source.copyright !== "string"
      || typeof source.records !== "number") throw new Error("Invalid network source");
    return source.records + " prefixes · " + source.published + " · " + source.copyright;
  });
  return { rows, skipped, network, at, sources: labels, windows };
}

export async function capture(token: string, { pid, started }: Task) {
  const { report, raw, executable, product } = await post(token, "capture", { pid, started });
  if (typeof raw !== "string") throw new Error("Missing capture");
  if (typeof executable !== "string") throw new Error("Invalid executable");
  const disk = object(product) && typeof product.name === "string" && typeof product.version === "string"
    ? { name: product.name, version: product.version } : null;
  return { report: readAnalysis(report), raw, executable, disk };
}

export async function scan(token: string, action: "start" | "cancel" | "status"): Promise<Scan> {
  const { state, folder, skipped, visited, count, packages } = await post(token, "scan", { action });
  if (typeof state !== "string" || typeof folder !== "string" || typeof skipped !== "number"
    || typeof visited !== "number" || typeof count !== "number" || !Array.isArray(packages)
    || !packages.every(component)) throw new Error("Invalid scan result");
  return { state, folder, skipped, visited, count, packages };
}

export async function advisories(token: string, ids: string[]) {
  const response = await post(token, "advisories", { ids });
  const checked: Record<string, string[]> = {};
  for (const id of ids) {
    const values = response[id];
    if (!Array.isArray(values) || !values.every(v => typeof v === "string")) throw new Error("Incomplete OSV results");
    checked[id] = values;
  }
  return checked;
}

export async function nvd(token: string, query: { name: string; version: string } | { cpe: string }) {
  const { items, partial } = await post(token, "nvd", query);
  if (!Array.isArray(items) || !items.every(v => typeof v === "string") || typeof partial !== "boolean")
    throw new Error("Invalid catalog response");
  return { items, partial };
}

type Assessment = {
  name: string; publisher: string; version: string; reason: string; cpe: string; ids: string[];
  running: RunningProcess[]; action: "Update" | "Review" | "No matches" | "Unchecked";
};

export async function installedScan(token: string, action: "start" | "status" | "stop", online = false) {
  const { rows, warnings, state, done, started, online: live, guidance } = await post(token, "installed-scan", { action, online });
  if (!Array.isArray(rows) || !rows.every((r): r is Assessment => object(r)
    && [r.name, r.publisher, r.version, r.reason, r.cpe].every(v => typeof v === "string")
    && typeof r.action === "string" && ["Update", "Review", "No matches", "Unchecked"].includes(r.action)
    && isRunningList(r.running) && Array.isArray(r.ids) && r.ids.every(id => typeof id === "string"))
    || !Array.isArray(warnings) || !warnings.every(w => typeof w === "string")
    || typeof state !== "string" || !["Ready", "Scanning", "Stopped", "Incomplete", "Finished"].includes(state)
    || typeof started !== "string" || typeof live !== "boolean" || !object(guidance)
    || !["Update", "Review", "No matches", "Unchecked"].every(key => typeof guidance[key] === "string")
    || typeof done !== "number" || !Number.isInteger(done) || done < 0 || done > rows.length)
    throw new Error("Invalid installed scan");
  return { rows, warnings, state, done, started, live, guidance };
}

export async function installed(token: string): Promise<{ apps: Registration[]; warnings: string[] }> {
  const { apps, warnings } = await post(token, "installed", {});
  if (!Array.isArray(apps) || !apps.every(isRegistration) || !Array.isArray(warnings)
    || !warnings.every(w => typeof w === "string")) throw new Error("Invalid Windows inventory");
  return { apps, warnings };
}
