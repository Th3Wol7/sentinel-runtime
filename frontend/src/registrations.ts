export type RunningProcess = { pid: number; started: string; executable: string; method: string };
export type Registration = {
  name: string; version: string; publisher: string; source: string; key: string;
  kind: "Application" | "Bundle" | "Framework" | "Resource" | "Desktop";
  running: RunningProcess[];
};

export function isRegistration(row: unknown): row is Registration {
  if (!row || typeof row !== "object") return false;
  const r = row as Record<string, unknown>;
  return [r.name, r.version, r.publisher, r.source, r.key].every(v => typeof v === "string")
    && typeof r.kind === "string" && ["Application", "Bundle", "Framework", "Resource", "Desktop"].includes(r.kind)
    && isRunningList(r.running);
}

export function isRunningList(value: unknown): value is RunningProcess[] {
  return Array.isArray(value) && value.every((p: unknown) => {
    if (!p || typeof p !== "object") return false;
    const process = p as Record<string, unknown>;
    return typeof process.pid === "number" && Number.isSafeInteger(process.pid) && process.pid > 0
      && [process.started, process.executable, process.method].every(v => typeof v === "string");
  });
}

type Group = { id: string; productId: string; records: Registration[] };

export function registrationGroups(apps: Registration[], raw: boolean, components: boolean, search: string) {
  const groups = new Map<string, Group>();
  const query = search.trim().toLowerCase();
  let hidden = 0;
  for (const row of apps) {
    if (!raw && !components && (row.kind === "Framework" || row.kind === "Resource")) {
      hidden++;
      continue;
    }
    const productId = JSON.stringify([row.name.trim().toLowerCase(), row.publisher.trim().toLowerCase(), row.version]);
    const id = raw ? JSON.stringify([row.source, row.key]) : productId;
    const group = groups.get(id);
    if (group) group.records.push(row);
    else groups.set(id, { id, productId, records: [row] });
  }
  const visible = [...groups.values()].filter(g => !query || g.records.some(r =>
    [r.name, r.version, r.publisher, r.source, r.key, r.kind].some(s => s.toLowerCase().includes(query))));
  return { visible, total: groups.size, hidden };
}
