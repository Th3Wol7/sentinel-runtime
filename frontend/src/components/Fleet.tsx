import { useCallback, useEffect, useState } from "react";
import {
  Agent,
  AgentReport,
  Conn,
  createUser,
  getAgent,
  healthWord,
  listAgents,
  login,
  MfaRequired,
  removeAgent,
  Role,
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

const roleWord = (r: Role) => (r === "admin" ? "Administrator" : "Viewer");

export function Fleet() {
  const [conn, setConn] = useState<Conn | null>(loadConn);
  const [server, setServer] = useState("http://localhost:8787");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [needMfa, setNeedMfa] = useState(false);
  const [mfaCode, setMfaCode] = useState("");
  const [agents, setAgents] = useState<Agent[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [detail, setDetail] = useState<{ agent: Agent; results: AgentReport[] } | null>(null);
  const [error, setError] = useState<string | null>(null);

  // New-operator form (admins only).
  const [nuName, setNuName] = useState("");
  const [nuPass, setNuPass] = useState("");
  const [nuRole, setNuRole] = useState<Role>("viewer");
  const [nuMsg, setNuMsg] = useState<string | null>(null);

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

  useEffect(() => {
    if (!conn) return;
    sessionStorage.setItem(STORE_KEY, JSON.stringify(conn));
    refresh(conn);
    const id = window.setInterval(() => refresh(conn), 5000);
    return () => window.clearInterval(id);
  }, [conn, refresh]);

  useEffect(() => {
    if (!conn || !selected) {
      setDetail(null);
      return;
    }
    getAgent(conn, selected)
      .then(setDetail)
      .catch((e: Error) => setError(e.message));
  }, [conn, selected, agents]);

  async function signIn() {
    if (!server.trim() || !username.trim() || !password) {
      setError("Enter the control plane address, a username, and a password.");
      return;
    }
    if (needMfa && !mfaCode.trim()) {
      setError("Enter the 6-digit code from your authenticator app.");
      return;
    }
    try {
      setConn(await login(server.trim(), username.trim(), password, needMfa ? mfaCode.trim() : undefined));
      setPassword("");
      setMfaCode("");
      setNeedMfa(false);
      setError(null);
    } catch (e) {
      if (e instanceof MfaRequired) {
        setNeedMfa(true);
        setError(e.message === "mfa" ? "This account requires a verification code." : e.message);
      } else {
        setError((e as Error).message);
      }
    }
  }
  function signOut() {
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

  async function addOperator() {
    if (!conn) return;
    if (!nuName.trim() || !nuPass) {
      setNuMsg("Enter a username and password.");
      return;
    }
    try {
      await createUser(conn, nuName.trim(), nuPass, nuRole);
      setNuMsg(`Added ${nuName.trim()} as ${roleWord(nuRole).toLowerCase()}.`);
      setNuName("");
      setNuPass("");
    } catch (e) {
      setNuMsg((e as Error).message);
    }
  }

  if (!conn) {
    return (
      <section className="groupbox" aria-label="Sign in">
        <div className="gb-head">Sign In</div>
        <div className="gb-body">
          <div className="connect">
            <label className="field">
              <span className="small">Control plane address</span>
              <input className="input" value={server} onChange={(e) => setServer(e.target.value)} />
            </label>
            <label className="field">
              <span className="small">Username</span>
              <input className="input" value={username} onChange={(e) => setUsername(e.target.value)} />
            </label>
            <label className="field">
              <span className="small">Password</span>
              <input
                className="input"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                onKeyDown={(e) => e.key === "Enter" && signIn()}
              />
            </label>
            {needMfa && (
              <label className="field">
                <span className="small">Verification code</span>
                <input
                  className="input num"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  value={mfaCode}
                  onChange={(e) => setMfaCode(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && signIn()}
                />
              </label>
            )}
            <button className="btn" onClick={signIn}>
              Sign in
            </button>
            {error && <p className="err small">{error}</p>}
          </div>
        </div>
      </section>
    );
  }

  const isAdmin = conn.role === "admin";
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
            <button className="btn btn-sm" onClick={signOut}>
              Sign out
            </button>
          </span>
        </div>
        <div className="gb-body">
          <p className="signed small">
            Signed in as <strong>{conn.username}</strong> — {roleWord(conn.role)}
          </p>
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

          {isAdmin && (
            <div className="operator">
              <div className="operator-head small">Add operator</div>
              <div className="operator-form">
                <input className="input" placeholder="Username" value={nuName} onChange={(e) => setNuName(e.target.value)} />
                <input
                  className="input"
                  type="password"
                  placeholder="Password"
                  value={nuPass}
                  onChange={(e) => setNuPass(e.target.value)}
                />
                <select className="input" value={nuRole} onChange={(e) => setNuRole(e.target.value as Role)}>
                  <option value="viewer">Viewer</option>
                  <option value="admin">Administrator</option>
                </select>
                <button className="btn btn-sm" onClick={addOperator}>
                  Add
                </button>
              </div>
              {nuMsg && <p className="small operator-msg">{nuMsg}</p>}
            </div>
          )}
        </div>
      </section>

      <section className="groupbox" aria-label="Agent details">
        <div className="gb-head">Agent Details</div>
        <div className="gb-body">
          {!detail ? (
            <p className="gb-note small">Select an agent to see its reports{isAdmin ? " and manage it" : ""}.</p>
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
              {isAdmin ? (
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
              ) : (
                <p className="gb-note small">Read-only access.</p>
              )}
            </div>
          )}
        </div>
      </section>
    </>
  );
}
