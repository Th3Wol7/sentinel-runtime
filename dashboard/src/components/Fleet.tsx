import { useCallback, useEffect, useState } from "react";
import {
  Agent,
  AgentReport,
  Conn,
  getAgent,
  healthWord,
  listAgents,
  removeAgent,
  timeAgo,
  upgradeAgent,
} from "../api";

const STORE_KEY = "sentinel.fleet.conn";

function loadConn(): Conn | null {
  try {
    const raw = sessionStorage.getItem(STORE_KEY);
    return raw ? (JSON.parse(raw) as Conn) : null;
  } catch {
    return null;
  }
}

export function Fleet() {
  const [conn, setConn] = useState<Conn | null>(loadConn);
  const [server, setServer] = useState("http://localhost:8787");
  const [token, setToken] = useState("");
  const [agents, setAgents] = useState<Agent[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [detail, setDetail] = useState<{ agent: Agent; results: AgentReport[] } | null>(null);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(
    (c: Conn) =>
      listAgents(c)
        .then((a) => {
          setAgents(a);
          setError(null);
        })
        .catch((e: Error) => setError(e.message)),
    [],
  );

  // Poll the fleet while connected.
  useEffect(() => {
    if (!conn) return;
    sessionStorage.setItem(STORE_KEY, JSON.stringify(conn));
    refresh(conn);
    const id = window.setInterval(() => refresh(conn), 5000);
    return () => window.clearInterval(id);
  }, [conn, refresh]);

  // Load detail for the selected agent.
  useEffect(() => {
    if (!conn || !selected) {
      setDetail(null);
      return;
    }
    getAgent(conn, selected)
      .then(setDetail)
      .catch((e: Error) => setError(e.message));
  }, [conn, selected, agents]);

  function connect() {
    if (!server.trim() || !token.trim()) {
      setError("Enter the control plane address and an admin key.");
      return;
    }
    setConn({ server: server.trim(), token: token.trim() });
  }
  function disconnect() {
    sessionStorage.removeItem(STORE_KEY);
    setConn(null);
    setAgents([]);
    setSelected(null);
  }

  async function act(fn: () => Promise<unknown>) {
    if (!conn) return;
    try {
      await fn();
      await refresh(conn);
    } catch (e) {
      setError((e as Error).message);
    }
  }

  if (!conn) {
    return (
      <section className="groupbox" aria-label="Connect to control plane">
        <div className="gb-head">Connect to Control Plane</div>
        <div className="gb-body">
          <div className="connect">
            <label className="field">
              <span className="small">Control plane address</span>
              <input className="input" value={server} onChange={(e) => setServer(e.target.value)} />
            </label>
            <label className="field">
              <span className="small">Admin key</span>
              <input
                className="input"
                type="password"
                value={token}
                onChange={(e) => setToken(e.target.value)}
                onKeyDown={(e) => e.key === "Enter" && connect()}
              />
            </label>
            <button className="btn" onClick={connect}>
              Connect
            </button>
            {error && <p className="err small">{error}</p>}
          </div>
        </div>
      </section>
    );
  }

  const latest = detail?.results[0]?.payload;

  return (
    <>
      <section className="groupbox" aria-label="Agents">
        <div className="gb-head gb-head-row">
          <span>Agents ({agents.length})</span>
          <span className="gb-actions">
            <button className="btn btn-sm" onClick={() => refresh(conn)}>
              Refresh
            </button>
            <button className="btn btn-sm" onClick={disconnect}>
              Disconnect
            </button>
          </span>
        </div>
        <div className="gb-body">
          {error && <p className="err small">{error}</p>}
          {agents.length === 0 ? (
            <p className="empty">No agents have enrolled yet.</p>
          ) : (
            <div className="list" role="list">
              <div className="list-head flist-head" aria-hidden="true">
                <span>Name</span>
                <span>Condition</span>
                <span>Version</span>
                <span className="right">Last seen</span>
              </div>
              {agents.map((a) => (
                <button
                  key={a.id}
                  className="vrow flist-row"
                  role="listitem"
                  aria-pressed={selected === a.id}
                  onClick={() => setSelected(selected === a.id ? null : a.id)}
                >
                  <span className="comp-name">{a.name}</span>
                  <span className="hl">
                    <span className={`sev-dot hl-${a.health}`} aria-hidden="true" />
                    {healthWord(a.health)}
                  </span>
                  <span className="num small">{a.version}</span>
                  <span className="small right">{timeAgo(a.last_seen)}</span>
                </button>
              ))}
            </div>
          )}
        </div>
      </section>

      <section className="groupbox" aria-label="Agent details">
        <div className="gb-head">Agent Details</div>
        <div className="gb-body">
          {!detail ? (
            <p className="gb-note small">Select an agent to see its reports and manage it.</p>
          ) : (
            <div className="detail">
              <h3 className="detail-name">{detail.agent.name}</h3>
              <dl className="kv">
                <dt>Condition</dt>
                <dd>{healthWord(detail.agent.health)}</dd>
                <dt>Reported version</dt>
                <dd className="num">{detail.agent.version}</dd>
                <dt>Last seen</dt>
                <dd>{timeAgo(detail.agent.last_seen)}</dd>
                <dt>Last report</dt>
                <dd>
                  {latest
                    ? `${latest.loaded?.length ?? 0} components active of ${latest.installed ?? 0} installed`
                    : "none yet"}
                </dd>
                <dt>Configuration</dt>
                <dd>
                  {Object.keys(detail.agent.config).length
                    ? Object.entries(detail.agent.config).map(([k, v]) => (
                        <span key={k} className="cfg">
                          {k}: {String(v)}
                        </span>
                      ))
                    : "default"}
                </dd>
              </dl>
              <div className="detail-actions">
                <button
                  className="btn btn-sm"
                  onClick={() => {
                    const v = window.prompt("Version to request this agent upgrade to:");
                    if (v) act(() => upgradeAgent(conn, detail.agent.id, v));
                  }}
                >
                  Request upgrade
                </button>
                <button
                  className="btn btn-sm"
                  onClick={() => {
                    if (window.confirm(`Remove ${detail.agent.name} from the fleet?`)) {
                      act(() => removeAgent(conn, detail.agent.id));
                      setSelected(null);
                    }
                  }}
                >
                  Remove agent
                </button>
              </div>
            </div>
          )}
        </div>
      </section>
    </>
  );
}
