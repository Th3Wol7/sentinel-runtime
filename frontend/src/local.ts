import { readAnalysis } from "./api";

type Peer = { ip: string; port: number; public: boolean; match: boolean };
export type Task = { pid: number; started: string; name: string; peers: Peer[]; listeners: number[] };
export type Snapshot = { rows: Task[]; skipped: number; network: boolean; at: string };
type Package = { id: string; ecosystem: string; name: string; version: string; path: string; copies: number };
export type Scan = { state: string; folder: string; visited: number; skipped: number; count: number; packages: Package[] };

function object(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
function task(row: unknown): row is Task {
  return object(row) && typeof row.pid === "number" && typeof row.started === "string" && typeof row.name === "string"
    && Array.isArray(row.listeners) && row.listeners.every(Number.isInteger)
    && Array.isArray(row.peers) && row.peers.every(p => object(p) && typeof p.ip === "string"
      && typeof p.port === "number" && typeof p.public === "boolean" && typeof p.match === "boolean");
}
function component(p: unknown): p is Package {
  return object(p) && typeof p.copies === "number"
    && [p.id, p.ecosystem, p.name, p.version, p.path].every(v => typeof v === "string");
}

async function post(token: string, route: string, body: object) {
  const response = await fetch("/v1/local/" + route, {
    method: "POST", redirect: "error", headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const result: unknown = await response.json();
  if (!object(result)) throw new Error("Invalid local response");
  if (!response.ok) throw new Error(typeof result.error === "string" ? result.error : "Local request failed");
  return result;
}

export async function snapshot(token: string, watch: string): Promise<Snapshot> {
  const { rows, skipped, network, at } = await post(token, "processes", { watch });
  if (!Array.isArray(rows) || !rows.every(task) || typeof skipped !== "number"
    || typeof network !== "boolean" || typeof at !== "string") throw new Error("Invalid process snapshot");
  return { rows, skipped, network, at };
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
