// Client for the control plane. The operator supplies the server address and an
// admin key at runtime; nothing is hard-coded.
export type Health = "healthy" | "stale" | "offline" | "pending";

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
  ts: number;
  payload: { loaded?: string[]; installed?: number; version?: string };
};

export type Conn = { server: string; token: string };

async function req(conn: Conn, path: string, method = "GET", body?: unknown): Promise<unknown> {
  let res: Response;
  try {
    res = await fetch(conn.server.replace(/\/$/, "") + path, {
      method,
      headers: { Authorization: `Bearer ${conn.token}`, "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new Error("Could not reach the control plane at that address.");
  }
  if (res.status === 401) throw new Error("The admin key was not accepted.");
  if (!res.ok) throw new Error(`The control plane returned an error (${res.status}).`);
  return res.status === 204 ? null : res.json();
}

export const listAgents = (c: Conn) => req(c, "/v1/agents").then((d) => (d as { agents: Agent[] }).agents);
export const getAgent = (c: Conn, id: string) =>
  req(c, `/v1/agents/${id}`) as Promise<{ agent: Agent; results: AgentReport[] }>;
export const removeAgent = (c: Conn, id: string) => req(c, `/v1/agents/${id}`, "DELETE");
export const upgradeAgent = (c: Conn, id: string, version: string) =>
  req(c, `/v1/agents/${id}/upgrade`, "POST", { version });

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
