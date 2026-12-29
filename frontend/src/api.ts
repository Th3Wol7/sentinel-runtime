import type { Analysis, Comparison } from "./data";
// Client for the control plane. Operators sign in with a username + password at
// runtime; the returned session token is used for subsequent calls.
export type Health = "healthy" | "stale" | "offline" | "pending";
export type Role = "admin" | "viewer";

export type Agent = {
  id: string;
  name: string;
  version: string;
  status: string;
  health: Health;
  last_seen: number | null;
  config: Record<string, unknown>;
  removed: boolean;
};

export type AgentReport = {
  capture_id?: number | null;
  ts: number;
  payload: {
    loaded?: string[]; installed?: number; version?: string; acquired_at?: string;
    snapshot?: { acquired_at?: string }; target?: { instance_id?: string; process?: string; pid?: number };
    evidence_hash?: string;
  };
};

export type Conn = { server: string; token: string; username: string; role: Role };

function base(server: string): string {
  return server.replace(/\/$/, "");
}

// When the dashboard is served same-origin by `sentinel-up`, talk to this origin
// (no address to type). In the Vite dev server (:5173) the control plane is
// separate, so fall back to the standard local port.
export function defaultServer(): string {
  const origin = window.location.origin;
  return origin.endsWith(":5173") ? "http://127.0.0.1:8787" : origin;
}

async function parse(res: Response): Promise<unknown> {
  if (res.status === 401) throw new Error("Those credentials were not accepted.");
  if (res.status === 403) throw new Error("Your account is not allowed to do that.");
  if (!res.ok) {
    const msg = await res.json().catch(() => ({}));
    throw new Error((msg as { error?: string }).error || `The control plane returned an error (${res.status}).`);
  }
  return res.status === 204 ? null : res.json();
}

async function send(server: string, path: string, method: string, token?: string, body?: unknown): Promise<unknown> {
  let res: Response;
  try {
    res = await fetch(base(server) + path, {
      method,
      headers: {
        "Content-Type": "application/json",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new Error("Could not reach the control plane at that address.");
  }
  return parse(res);
}

// Thrown when the account has MFA enabled and no/invalid code was supplied.
export class MfaRequired extends Error {}

export async function login(server: string, username: string, password: string, code?: string): Promise<Conn> {
  let res: Response;
  try {
    res = await fetch(base(server) + "/v1/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password, ...(code ? { code } : {}) }),
    });
  } catch {
    throw new Error("Could not reach the control plane at that address.");
  }
  if (res.status === 401) {
    const b = (await res.json().catch(() => ({}))) as { mfa_required?: boolean };
    if (b.mfa_required) throw new MfaRequired(code ? "That verification code was not accepted." : "mfa");
    throw new Error("Those credentials were not accepted.");
  }
  if (!res.ok) throw new Error(`The control plane returned an error (${res.status}).`);
  const out = (await res.json()) as { token: string; username: string; role: Role };
  return { server: base(server), token: out.token, username: out.username, role: out.role };
}

const req = (c: Conn, path: string, method = "GET", body?: unknown) => send(c.server, path, method, c.token, body);

export const timelineFor = (c: Conn, id: string) => req(c, `/v1/agents/${id}/timeline`);
export const compareReports = (c: Conn, before: string, after: string) =>
  req(c, `/v1/reports/${encodeURIComponent(before)}/compare/${encodeURIComponent(after)}`);
export const setPolicy = (c: Conn, id: string, paused: boolean, scan_interval?: number) =>
  req(c, `/v1/agents/${id}/config`, "PUT", { config: { paused, scan_interval } });

export const listAgents = (c: Conn) => req(c, "/v1/agents").then((d) => (d as { agents: Agent[] }).agents);
export const getAgent = (c: Conn, id: string) =>
  req(c, `/v1/agents/${id}?summary=1`) as Promise<{ agent: Agent; results: AgentReport[] }>;
export const removeAgent = (c: Conn, id: string) => req(c, `/v1/agents/${id}`, "DELETE");
export const upgradeAgent = (c: Conn, id: string, version: string) =>
  req(c, `/v1/agents/${id}/upgrade`, "POST", { version });
export const createUser = (c: Conn, username: string, password: string, role: Role) =>
  req(c, "/v1/users", "POST", { username, password, role });

// ---- admin: users, API keys, audit, MFA ----
export type User = { username: string; role: Role; created_at: number };
export type ApiKey = { id: string; name: string; role: Role; owner: string; created_at: number; last_used: number | null };
export type AuditEntry = { ts: number; actor: string; action: string; target: string };

export const listUsers = (c: Conn) => req(c, "/v1/users").then((d) => (d as { users: User[] }).users);
export const deleteUser = (c: Conn, name: string) => req(c, `/v1/users/${encodeURIComponent(name)}`, "DELETE");
export const setPassword = (c: Conn, name: string, password: string) =>
  req(c, `/v1/users/${encodeURIComponent(name)}/password`, "PUT", { password });

export const listApiKeys = (c: Conn) => req(c, "/v1/apikeys").then((d) => (d as { api_keys: ApiKey[] }).api_keys);
export const createApiKey = (c: Conn, name: string, role: Role) =>
  req(c, "/v1/apikeys", "POST", { name, role }) as Promise<{ id: string; key: string }>;
export const deleteApiKey = (c: Conn, id: string) => req(c, `/v1/apikeys/${id}`, "DELETE");

export const listAudit = (c: Conn) => req(c, "/v1/audit").then((d) => (d as { audit: AuditEntry[] }).audit);
export const enrollInfo = (c: Conn) => req(c, "/v1/enroll-info") as Promise<{ enroll_token: string }>;

export const mfaSetup = (c: Conn) => req(c, "/v1/mfa/setup", "POST") as Promise<{ secret: string; otpauth_uri: string }>;
export const mfaEnable = (c: Conn, code: string) => req(c, "/v1/mfa/enable", "POST", { code });
export const mfaDisable = (c: Conn, code: string) => req(c, "/v1/mfa/disable", "POST", { code });

export const STORE_KEY = "sentinel.fleet.conn";
export function loadConn(): Conn | null {
  try {
    const raw = sessionStorage.getItem(STORE_KEY);
    return raw ? (JSON.parse(raw) as Conn) : null;
  } catch {
    return null;
  }
}

export type Evidence = {
  id: number;
  case_id: string;
  kind: string;
  key: string;
  data: Record<string, unknown>;
  source: string;
  ts: number;
};
export type Note = { id: number; case_id: string; author: string; ts: number; body: string };
export type AssistResult = { answer: string; cited: unknown[]; evidence: unknown[] };

export async function caseHistory(c: Conn, id: string) {
  const data = await req(c, `/v1/cases/${encodeURIComponent(id)}/export`);
  if (!data || typeof data !== "object" || !("case" in data) || data.case !== id ||
      !("evidence" in data) || !Array.isArray(data.evidence) || !("notes" in data) || !Array.isArray(data.notes))
    throw Error("Invalid case history");
  return [...data.evidence.map(e => {
    if (!e || !Number.isFinite(e.ts) || typeof e.key !== "string" || typeof e.kind !== "string") throw Error("Invalid evidence");
    return { ts: Number(e.ts), kind: "evidence_recorded", host: id, subject: String(e.key),
      detail: `${e.kind} #${e.id} · ${e.source || "Unknown source"}` };
  }), ...data.notes.map(n => {
    if (!n || !Number.isFinite(n.ts) || typeof n.author !== "string" || typeof n.body !== "string") throw Error("Invalid note");
    return { ts: Number(n.ts), kind: "note_added", host: id, subject: String(n.author), detail: String(n.body) };
  })];
}

export const searchEvidence = (c: Conn, q: string, kind?: string) =>
  req(c, `/v1/search?q=${encodeURIComponent(q)}${kind ? `&kind=${encodeURIComponent(kind)}` : ""}`).then(
    (d) => (d as { results: Evidence[] }).results,
  );
export const listNotes = (c: Conn, caseId: string) =>
  req(c, `/v1/notes?case=${encodeURIComponent(caseId)}`).then((d) => (d as { notes: Note[] }).notes);
export const addNote = (c: Conn, caseId: string, body: string) => req(c, "/v1/notes", "POST", { case: caseId, body });
export const assist = (c: Conn, question: string, caseId?: string) =>
  req(c, "/v1/assist", "POST", { question, ...(caseId ? { case: caseId } : {}) }) as Promise<AssistResult>;

export function timeAgo(ts: number | null): string {
  if (!ts) return "never";
  const s = Math.max(0, Math.floor(Date.now() / 1000 - ts));
  if (s < 10) return "just now";
  if (s < 60) return `${s} seconds ago`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} minute${m === 1 ? "" : "s"} ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h} hour${h === 1 ? "" : "s"} ago`;
  return `${Math.floor(h / 24)} day${h < 48 ? "" : "s"} ago`;
}

export function healthWord(h: Health): string {
  return { healthy: "Healthy", stale: "Falling behind", offline: "Offline", pending: "Awaiting first report" }[h];
}

// ---- server-side capture analysis ----
export type ReportSummary = { id: string; name: string; mode: string; ts: number; components?: number | null; findings: number };

export async function listReports(c: Conn): Promise<ReportSummary[]> {
  const data = await req(c, "/v1/reports");
  if (!data || typeof data !== "object" || !("reports" in data) || !Array.isArray(data.reports)
    || !data.reports.every(r => r && typeof r.id === "string" && typeof r.name === "string"
      && typeof r.mode === "string" && Number.isFinite(r.ts) && Number.isInteger(r.findings) && (r.components == null || Number.isInteger(r.components)))) {
    throw new Error("Invalid report history.");
  }
  return data.reports;
}

export async function downloadInvestigation(c: Conn, id: string, bom = false) {
  const response = await fetch(base(c.server) + "/v1/reports/" + encodeURIComponent(id) + (bom ? "/cyclonedx" : ""), {
    headers: { Authorization: "Bearer " + c.token },
  });
  if (!response.ok) throw new Error("Report unavailable");
  return response.blob();
}

export async function getReport(c: Conn, id: string) {
  const data = await req(c, "/v1/reports/" + encodeURIComponent(id));
  return readAnalysis(data, id);
}

function strings(values: unknown): values is string[] {
  return Array.isArray(values) && values.every(v => typeof v === "string");
}

function isComparison(value: unknown): value is Comparison {
  return !!value && typeof value === "object" && "build_hash" in value && typeof value.build_hash === "string"
    && "skipped" in value && strings(value.skipped) && "files_skipped" in value && Number.isInteger(value.files_skipped)
    && "components" in value && Array.isArray(value.components) && value.components.every(c =>
      c && typeof c.name === "string" && strings(c.build_versions)
      && (c.runtime_version === null || typeof c.runtime_version === "string")
      && ["matched", "runtime_only", "build_only", "version_changed", "uncertain"].includes(c.status));
}

export function evidenceRecord(report: unknown, path: string) {
  if (!/^\/(inventory\/\d+|findings\/\d+|metadata\/target|metadata\/collector_receipt|recovered\/context)(\/\w+)*$/.test(path)) return;
  let current = report;
  let record;
  for (const [i, key] of path.slice(1).split("/").entries()) {
    if (!current || typeof current !== "object" || !Object.prototype.hasOwnProperty.call(current, key)) return;
    current = (current as Record<string, unknown>)[key];
    if (i === 1) record = current;
  }
  if (current != null) return record;
}

export function readAnalysis(value: unknown, id?: string): Analysis {
  const data = Array.isArray(value) ? { findings: value } : value;
  if (!data || typeof data !== "object" || (id && (!("id" in data) || data.id !== id))
    || !("findings" in data) || !Array.isArray(data.findings)) throw new Error("Invalid report");
  const legacy = !("inventory" in data) && !id;
  const findings = legacy ? data.findings.map(f => ({
    ...f,
    distribution: f?.distribution ?? f?.component ?? f?.package ?? "Unknown component",
    version: f?.version ?? "unknown",
    functions: f?.functions ?? [],
    risk: f?.risk ?? null,
    loaded: f?.loaded ?? null,
    reachable: f?.reachable ?? null,
    evidence: f?.evidence ?? null,
  })) : data.findings;
  if (!findings.every(f => f && typeof f.cve === "string" && f.cve.trim() && typeof f.distribution === "string"
      && (f.epss == null || (Number.isFinite(f.epss) && f.epss >= 0 && f.epss <= 1))
      && (f.risk == null || (Number.isFinite(f.risk) && f.risk >= 0 && f.risk <= 100))
      && [f.loaded, f.executed, f.reachable, f.kev].every(v => v == null || typeof v === "boolean")
      && (f.intelligence == null || (["OSV", "offline rules"].includes(f.intelligence.source)
        && strings(f.intelligence.advisories) && typeof f.intelligence.public_poc_reference === "boolean"
        && (f.intelligence.kev_ids == null || strings(f.intelligence.kev_ids))
        && (f.intelligence.epss_by_cve == null || Object.values(f.intelligence.epss_by_cve)
          .every(v => typeof v === "number" && v >= 0 && v <= 1))))
      && (f.evidence == null || strings(f.evidence))
      && [f.severity, f.fixed_version, f.ecosystem, f.maturity, f.finding_id, f.recommendation, f.assessment,
        f.detection_method, f.states?.reachable, f.provenance?.timestamp, f.provenance?.ruleset_version].every(v => v == null || typeof v === "string")
      && (f.risk_breakdown == null || (f.risk_breakdown.points && typeof f.risk_breakdown.points === "object"
        && Object.values(f.risk_breakdown.points).every(Number.isFinite)))
      && typeof f.version === "string" && strings(f.functions) && (f.observed_calls === undefined || strings(f.observed_calls))
      && [f.priority, f.priority_reason, f.attribution_method].every(v => v === undefined || typeof v === "string"))) throw new Error("Invalid findings");
  const inventory = "inventory" in data ? data.inventory : [];
  const recovered = "recovered" in data ? data.recovered : null;
  if (!Array.isArray(inventory) || !inventory.every(c => c && typeof c.ref === "string" && typeof c.name === "string"
    && (c.version === null || typeof c.version === "string") && ["module", "distribution", "shared_object"].includes(c.kind)
    && ["unchecked", "no_match", "matched"].includes(c.correlation)
    && (c.dynamic_imports === undefined || strings(c.dynamic_imports))
    && [c.attribution, c.unchecked_reason, c.ecosystem].every(v => v == null || typeof v === "string")
    && (c.files === undefined || (c.files && typeof c.files === "object" && Object.values(c.files).every(records =>
      Array.isArray(records) && records.every(r => r && typeof r.file === "string" && typeof r.sha256 === "string"
        && typeof r.hash_checked === "boolean"))))
    && [c.loaded, c.installed, c.executed].every(x => x === true || x === null)
    && [c.load_evidence, c.trace_evidence].every(a => Array.isArray(a) && a.every(m => typeof m === "string")))
    || typeof recovered !== "object" || Array.isArray(recovered)) throw new Error("Invalid inventory");
  const refs = new Set(inventory.map(c => c.ref));
  if (refs.size !== inventory.length || (refs.size && data.findings.some(f => !refs.has(f.component_ref))))
    throw new Error("Invalid component reference");
  const comparison = "comparison" in data ? data.comparison : null;
  if (comparison !== null && (!isComparison(comparison)
    || comparison.components.some(c => c.component_ref !== null && !refs.has(c.component_ref))))
    throw new Error("Invalid build comparison");
  const metadata = "metadata" in data ? data.metadata : undefined;
  if (metadata !== undefined && (!metadata || typeof metadata !== "object"
    || ("feed_scope" in metadata && typeof metadata.feed_scope !== "string")
    || ("advisory_coverage" in metadata && typeof metadata.advisory_coverage !== "string")
    || ("timestamp" in metadata && metadata.timestamp != null && typeof metadata.timestamp !== "string")
    || ("target" in metadata && (!metadata.target || typeof metadata.target !== "object"
      || Object.entries(metadata.target).some(([key, v]) => ["instance_id", "started_at", "container_id"].includes(key)
        && v != null && typeof v !== "string"))))) throw new Error("Invalid metadata");
  if (metadata && "engine_version" in metadata && metadata.engine_version === "2.4") {
    const graph = "graph" in data && data.graph;
    if (!graph || typeof graph !== "object" || !("nodes" in graph) || !Array.isArray(graph.nodes)
      || !("edges" in graph) || !Array.isArray(graph.edges) || !("evidence_hash" in metadata)
      || typeof metadata.evidence_hash !== "string" || !/^[a-f0-9]{64}$/.test(metadata.evidence_hash)
      || !graph.nodes.every(n => n && [n.id, n.name, n.label].every(v => typeof v === "string")
        && (n.version == null || typeof n.version === "string")
        && (n.component_ref == null || refs.has(n.component_ref)))) throw new Error("Invalid runtime graph");
    const nodes = new Map(graph.nodes.map(n => [n.id, n]));
    if (nodes.size !== graph.nodes.length || !graph.edges.every(e => {
      if (!e || !nodes.has(e.source) || !nodes.has(e.target) || typeof e.type !== "string"
        || typeof e.observed !== "boolean" || typeof e.evidence_source !== "string"
        || !Number.isFinite(e.confidence) || e.confidence < 0 || e.confidence > 100
        || e.artifact !== metadata.evidence_hash) return false;
      const record = evidenceRecord(data, e.evidence_source);
      if (!record || typeof record !== "object") return false;
      if (e.type === "RELAYED_CAPTURE" || e.evidence_source.startsWith("/metadata/collector_receipt")) {
        const relay = nodes.get(e.source);
        return e.type === "RELAYED_CAPTURE" && e.evidence_source === "/metadata/collector_receipt"
          && e.observed && relay?.label === "Collector" && nodes.get(e.target)?.label === "Process"
          && "artifact" in record && record.artifact === metadata.evidence_hash
          && "agent" in record && record.agent === relay.name
          && "binding" in record && typeof record.binding === "string" && record.binding === e.binding
          && "mac" in record && typeof record.mac === "string" && /^[a-f0-9]{64}$/.test(record.mac);
      }
      if ("ref" in record) return record.ref === nodes.get(e.target).component_ref;
      if ("finding_id" in record) return record.finding_id === e.finding_id;
      return e.finding_id == null;
    })) throw new Error("Invalid graph evidence");
  }
  return { ...data, findings, recovered, inventory, comparison, metadata };
}

export type AnalyzeResult = Analysis & { id: string; mode: string; reachability?: boolean; online?: boolean };

export async function fleetCapture(c: Conn, agent: string, id: number) {
  const res = await fetch(base(c.server) + `/v1/agents/${encodeURIComponent(agent)}/captures/${id}`, {
    headers: { Authorization: `Bearer ${c.token}` },
  });
  if (!res.ok) throw new Error("Could not retrieve workload capture.");
  return new File([await res.blob()], `capture-${id}.json`, { type: "application/json" });
}

export async function analyzeCapture(
  c: Conn,
  file: File,
  opts: { build?: File | null; online?: boolean; source?: File | null } = {},
): Promise<AnalyzeResult> {
  const form = new FormData();
  form.append("file", file);
  if (opts.online) form.append("online", "1");
  if (opts.build) form.append("build", opts.build);
  if (opts.source) form.append("source", opts.source);
  let res: Response;
  try {
    res = await fetch(base(c.server) + "/v1/analyze", {
      method: "POST",
      headers: { Authorization: `Bearer ${c.token}` }, // no Content-Type: the browser sets the multipart boundary
      body: form,
    });
  } catch {
    throw new Error("Could not reach the control plane to analyze this capture.");
  }
  const result = await parse(res) as AnalyzeResult;
  return { ...result, ...readAnalysis(result, result.id) };
}

// ---- live vuln-feed status ----
export type FeedStatus = { osv: boolean; epss: boolean; kev: boolean };

export async function fetchFeeds(server?: string): Promise<FeedStatus> {
  const res = await fetch(base(server || defaultServer()) + "/v1/feeds");
  if (!res.ok) throw new Error("feed status unavailable");
  return res.json();
}
