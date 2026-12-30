type Info = {
  product: string; version: string; source: string; status: string; command: string;
  ids: string[]; advisory?: string | null; condition?: string; cpe?: string; origin?: string; release?: string;
};
type Observation = {
  pid: number; name: string; started: string; first: string; last: string; priority: string;
  info: Partial<Info>; reasons: string[]; listeners: number[]; loopback: number[]; rules: string[];
  peers: { ip: string; port: number; listed?: string; first: string; last: string }[];
};
type Results = {
  samples: number; at: string; network: number; checked: number; skipped: number;
  rows: Observation[]; public: number; matches: number; warnings: string[]; containers: string[];
  sources: { published: string; records: number; sha256: string }[];
};
export type Review = { state: "Ready" | "Scanning" | "Incomplete"; samples?: 0 } |
  ({ state: "Scanning" | "Stopped" | "Finished" | "Incomplete" } & Results);

function object(x: unknown): x is Record<string, unknown> {
  return !!x && typeof x === "object" && !Array.isArray(x);
}
const string = (x: unknown) => typeof x === "string";
const strings = (x: unknown) => Array.isArray(x) && x.every(string);
const count = (x: unknown) => typeof x === "number" && Number.isSafeInteger(x) && x >= 0;

function validInfo(x: unknown) {
  return object(x) && (!Object.keys(x).length ||
    ([x.product, x.version, x.source, x.status, x.command].every(string) && strings(x.ids)
      && [x.cpe, x.origin, x.release, x.advisory, x.condition].every(field => field == null || string(field))));
}

function valid(x: Record<string, unknown>): x is Review {
  if (!("rows" in x)) return x.state === "Ready" || (x.samples === 0 && (x.state === "Scanning" || x.state === "Incomplete"));
  return ["Scanning", "Stopped", "Finished", "Incomplete"].includes(String(x.state)) && string(x.state)
    && [x.samples, x.network, x.checked, x.skipped, x.public, x.matches].every(count) && string(x.at)
    && strings(x.warnings) && strings(x.containers) && Array.isArray(x.sources)
    && x.sources.every(s => object(s) && string(s.published) && count(s.records) && string(s.sha256))
    && Array.isArray(x.rows) && x.rows.every(r => object(r) && count(r.pid)
      && [r.name, r.started, r.first, r.last, r.priority].every(string)
      && validInfo(r.info) && strings(r.reasons) && strings(r.rules)
      && Array.isArray(r.listeners) && r.listeners.every(count) && Array.isArray(r.loopback) && r.loopback.every(count)
      && Array.isArray(r.peers) && r.peers.every(p => object(p) && string(p.ip) && count(p.port)
        && string(p.first) && string(p.last) && (p.listed === undefined || string(p.listed))));
}

export function readReview(x: Record<string, unknown>): Review {
  if (!valid(x)) throw new Error("Invalid computer scan response");
  return x;
}
