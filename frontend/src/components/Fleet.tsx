import { useCallback, useEffect, useState } from "react";
import {
  makeStyles, tokens, shorthands,
  Card, CardHeader, Field, Input, Button, Dropdown, Option, Badge, Divider, Spinner,
  Table, TableHeader, TableRow, TableHeaderCell, TableBody, TableCell,
  Text, Title3, Subtitle2, Body1, Caption1, MessageBar, MessageBarBody, InfoLabel,
  Dialog, DialogSurface, DialogBody, DialogTitle, DialogContent, DialogActions, DialogTrigger,
} from "@fluentui/react-components";
import { ArrowClockwise16Regular, SignOut20Regular, PersonAdd16Regular, AddCircle16Regular } from "@fluentui/react-icons";
import { WorkloadHistory } from "./Operations";
import { EnrollWizard } from "./EnrollWizard";
import {
  Agent, AgentReport, Conn, analyzeCapture, fleetCapture, createUser, defaultServer, getAgent, healthWord, listAgents, login,
  MfaRequired, removeAgent, Role, timeAgo, upgradeAgent,
} from "../api";

import type { OnAnalysis } from "../data";

const roleWord = (r: Role) => (r === "admin" ? "Administrator" : "Viewer");
const healthColor = (h: Agent["health"]) =>
  ({ healthy: "success", stale: "warning", offline: "danger", pending: "informative" }[h] as any);

const useStyles = makeStyles({
  signin: { maxWidth: "380px", ...shorthands.padding(tokens.spacingVerticalXL) },
  fields: { display: "flex", flexDirection: "column", gap: tokens.spacingVerticalM },
  cols: { display: "grid", gridTemplateColumns: "minmax(0, 1.4fr) minmax(0, 1fr)", gap: tokens.spacingHorizontalL, alignItems: "start" },
  head: { display: "flex", justifyContent: "space-between", alignItems: "center", gap: tokens.spacingHorizontalM, flexWrap: "wrap" },
  rowClickable: { cursor: "pointer" },
  mono: { fontVariantNumeric: "slashed-zero tabular-nums" },
  dim: { color: tokens.colorNeutralForeground3 },
  kv: { display: "grid", gridTemplateColumns: "auto 1fr", columnGap: tokens.spacingHorizontalL, rowGap: tokens.spacingVerticalS, alignItems: "baseline", marginTop: tokens.spacingVerticalM },
  op: { display: "flex", gap: tokens.spacingHorizontalS, flexWrap: "wrap", alignItems: "end", marginTop: tokens.spacingVerticalM },
  actions: { display: "flex", gap: tokens.spacingHorizontalS, marginTop: tokens.spacingVerticalL },
});

export function Fleet({ conn, setConn, onFindings }: { onFindings: OnAnalysis; conn: Conn | null; setConn: (value: Conn | null) => void }) {
  const styles = useStyles();
  const [server, setServer] = useState(defaultServer);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [needMfa, setNeedMfa] = useState(false);
  const [mfaCode, setMfaCode] = useState("");
  const [agents, setAgents] = useState<Agent[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [detail, setDetail] = useState<{ agent: Agent; results: AgentReport[] } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [nuName, setNuName] = useState("");
  const [nuPass, setNuPass] = useState("");
  const [nuRole, setNuRole] = useState<Role>("viewer");
  const [nuMsg, setNuMsg] = useState<string | null>(null);
  const [upVer, setUpVer] = useState("");
  const [busy, setBusy] = useState(false);
  const [online, setOnline] = useState(false);
  const [captureError, setCaptureError] = useState("");
  const [loaded, setLoaded] = useState(false);

  const refresh = useCallback((c: Conn) =>
    listAgents(c).then((a) => { setAgents(a); setError(null); }).catch((e: Error) => setError(e.message)).finally(() => setLoaded(true)), []);

  useEffect(() => {
    if (!conn) return;
    refresh(conn);
    const id = window.setInterval(() => refresh(conn), 5000);
    return () => window.clearInterval(id);
  }, [conn, refresh]);

  useEffect(() => {
    if (!conn || !selected) { setDetail(null); return; }
    let current = true;
    getAgent(conn, selected).then(result => { if (current) setDetail(result); })
      .catch((e: Error) => { if (current) setError(e.message); });
    return () => { current = false; };
  }, [conn, selected, agents]);

  async function openCapture(row: AgentReport, analyze: boolean) {
    if (!conn || !detail || !row.capture_id) return;
    setBusy(true);
    setCaptureError("");
    try {
      const file = await fleetCapture(conn, detail.agent.id, row.capture_id);
      if (analyze) {
        const result = await analyzeCapture(conn, file, { online });
        if (result.metadata?.evidence_hash !== row.payload.evidence_hash) throw new Error("Capture digest mismatch.");
        onFindings(result, file.name);
      } else {
        const link = document.createElement("a");
        link.href = URL.createObjectURL(file);
        link.download = file.name;
        link.click();
        URL.revokeObjectURL(link.href);
      }
    } catch (e) {
      setCaptureError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function signIn() {
    if (!server.trim() || !username.trim() || !password) { setError("Enter the control plane address, a username, and a password."); return; }
    if (needMfa && !mfaCode.trim()) { setError("Enter the 6-digit code from your authenticator app."); return; }
    try {
      setConn(await login(server.trim(), username.trim(), password, needMfa ? mfaCode.trim() : undefined));
      setPassword(""); setMfaCode(""); setNeedMfa(false); setError(null);
    } catch (e) {
      if (e instanceof MfaRequired) { setNeedMfa(true); setError(e.message === "mfa" ? "This account requires a verification code." : e.message); }
      else setError((e as Error).message);
    }
  }
  function signOut() { setConn(null); setAgents([]); setSelected(null); }
  async function act(fn: () => Promise<unknown>) {
    if (!conn) return;
    try { await fn(); await refresh(conn); } catch (e) { setError((e as Error).message); }
  }
  async function addOperator() {
    if (!conn) return;
    if (!nuName.trim() || !nuPass) { setNuMsg("Enter a username and password."); return; }
    try { await createUser(conn, nuName.trim(), nuPass, nuRole); setNuMsg(`Added ${nuName.trim()} as ${roleWord(nuRole).toLowerCase()}.`); setNuName(""); setNuPass(""); }
    catch (e) { setNuMsg((e as Error).message); }
  }

  if (!conn) {
    return (
      <Card className={styles.signin}>
        <CardHeader header={<Title3>Sign in</Title3>} description={<Caption1>Connect to a control plane to manage the agent fleet and investigate.</Caption1>} />
        <div className={styles.fields}>
          <Field label="Control plane address"><Input value={server} onChange={(_, d) => setServer(d.value)} /></Field>
          <Field label="Username"><Input value={username} onChange={(_, d) => setUsername(d.value)} /></Field>
          <Field label="Password"><Input type="password" value={password} onChange={(_, d) => setPassword(d.value)} onKeyDown={(e) => e.key === "Enter" && signIn()} /></Field>
          {needMfa && (
            <Field label={<InfoLabel info="The 6-digit code from your authenticator app.">Verification code</InfoLabel>}>
              <Input inputMode="numeric" autoComplete="one-time-code" value={mfaCode} onChange={(_, d) => setMfaCode(d.value)} onKeyDown={(e) => e.key === "Enter" && signIn()} />
            </Field>
          )}
          <Button appearance="primary" onClick={signIn}>Sign in</Button>
          <Caption1 className={styles.dim}>First time? Sign in as <strong>admin</strong> with the password <code>sentinel-up</code> printed in your terminal (also in <code>sentinel-data/config.json</code>). See Help - Sign in &amp; credentials.</Caption1>
          {error && <MessageBar intent="error"><MessageBarBody>{error}</MessageBarBody></MessageBar>}
        </div>
      </Card>
    );
  }

  const isAdmin = conn.role === "admin";
  const latest = detail?.results[0]?.payload;
  const acquired = latest?.acquired_at ?? latest?.snapshot?.acquired_at;
  const captured = typeof acquired === "string" ? Date.parse(acquired) : NaN;
  const instance = latest?.target?.instance_id;

  return (
    <div className={styles.cols}>
      <Card>
        <div className={styles.head}>
          <Subtitle2>Agents ({agents.length})</Subtitle2>
          <div style={{ display: "flex", gap: tokens.spacingHorizontalS }}>
            {isAdmin && (
              <EnrollWizard conn={conn} onEnrolled={() => refresh(conn)}>
                <Button size="small" appearance="primary" icon={<AddCircle16Regular />}>Enroll agent</Button>
              </EnrollWizard>
            )}
            <Button size="small" icon={<ArrowClockwise16Regular />} onClick={() => refresh(conn)}>Refresh</Button>
            <Button size="small" icon={<SignOut20Regular />} onClick={signOut}>Sign out</Button>
          </div>
        </div>
        <Caption1 className={styles.dim}>Signed in as <strong>{conn.username}</strong> - {roleWord(conn.role)}</Caption1>
        {error && <MessageBar intent="error" style={{ marginTop: tokens.spacingVerticalS }}><MessageBarBody>{error}</MessageBarBody></MessageBar>}

        {!loaded ? (
          <div style={{ display: "flex", justifyContent: "center", padding: tokens.spacingVerticalXXL }}><Spinner label="Loading agents…" /></div>
        ) : agents.length === 0 ? (
          <Body1 className={styles.dim} style={{ marginTop: tokens.spacingVerticalL }}>No agents have enrolled yet. Install an agent and point it at this control plane.</Body1>
        ) : (
          <Table size="small" aria-label="Agents" style={{ marginTop: tokens.spacingVerticalM }}>
            <TableHeader>
              <TableRow>
                <TableHeaderCell>Name</TableHeaderCell>
                <TableHeaderCell><InfoLabel info="Healthy = reporting on schedule; Falling behind = late; Offline = silent; Awaiting first report = just enrolled.">Condition</InfoLabel></TableHeaderCell>
                <TableHeaderCell>Version</TableHeaderCell>
                <TableHeaderCell>Last seen</TableHeaderCell>
              </TableRow>
            </TableHeader>
            <TableBody>
              {agents.map((a) => (
                <TableRow key={a.id} className={styles.rowClickable} appearance={selected === a.id ? "brand" : "none"}
                  onClick={() => setSelected(selected === a.id ? null : a.id)}>
                  <TableCell><Text weight="semibold">{a.name}</Text></TableCell>
                  <TableCell><Badge appearance="filled" color={healthColor(a.health)}>{healthWord(a.health)}</Badge></TableCell>
                  <TableCell><span className={styles.mono}>{a.version}</span></TableCell>
                  <TableCell><Caption1>{timeAgo(a.last_seen)}</Caption1></TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}

        {isAdmin && (
          <>
            <Divider style={{ margin: `${tokens.spacingVerticalL} 0` }} />
            <Subtitle2>Add operator</Subtitle2>
            <div className={styles.op}>
              <Field label="Username"><Input value={nuName} onChange={(_, d) => setNuName(d.value)} /></Field>
              <Field label="Password"><Input type="password" value={nuPass} onChange={(_, d) => setNuPass(d.value)} /></Field>
              <Field label="Role">
                <Dropdown value={roleWord(nuRole)} selectedOptions={[nuRole]} onOptionSelect={(_, d) => setNuRole(d.optionValue as Role)}>
                  <Option value="viewer">Viewer</Option>
                  <Option value="admin">Administrator</Option>
                </Dropdown>
              </Field>
              <Button icon={<PersonAdd16Regular />} onClick={addOperator}>Add</Button>
            </div>
            {nuMsg && <Caption1 className={styles.dim} style={{ display: "block", marginTop: tokens.spacingVerticalS }}>{nuMsg}</Caption1>}
          </>
        )}
      </Card>

      <Card>
        <Subtitle2 block>Agent details</Subtitle2>
        {!detail || detail.agent.id !== selected ? (
          <Body1 className={styles.dim} style={{ marginTop: tokens.spacingVerticalM }}>Select an agent to see its reports{isAdmin ? " and manage it" : ""}.</Body1>
        ) : (
          <>
            <Title3 style={{ marginTop: tokens.spacingVerticalS }}>{detail.agent.name}</Title3>
            <dl className={styles.kv}>
              <dt className={styles.dim}>Condition</dt><dd><Badge appearance="filled" color={healthColor(detail.agent.health)}>{healthWord(detail.agent.health)}</Badge></dd>
              <dt className={styles.dim}>Reported version</dt><dd className={styles.mono}>{detail.agent.version}</dd>
              <dt className={styles.dim}>Last seen</dt><dd>{timeAgo(detail.agent.last_seen)}</dd>
              <dt className={styles.dim}>Last upload</dt><dd>{timeAgo(detail.results[0]?.ts ?? null)}</dd>
              <dt className={styles.dim}>Capture age</dt>
              <dd>{Number.isFinite(captured) ? (captured > Date.now() ? "Future timestamp" : timeAgo(captured / 1000)) : "Unknown"}</dd>
              <dt className={styles.dim}>Workload instance</dt>
              <dd style={{ overflowWrap: "anywhere" }}>{typeof instance === "string" ? instance : "Unknown"}</dd>
              {detail.agent.status === "capture_error" && <><dt>Capture status</dt><dd>Read or upload failed</dd></>}
              <dt className={styles.dim}>Last report</dt>
              <dd>{latest ? `${latest.loaded?.length ?? 0} module names / ${latest.installed ?? 0} installed packages` : "none yet"}</dd>
              <dt className={styles.dim}>Configuration</dt>
              <dd>{Object.keys(detail.agent.config).length
                ? Object.entries(detail.agent.config).map(([k, v]) => <Badge key={k} appearance="outline" style={{ marginRight: 4 }}>{k}: {String(v)}</Badge>)
                : <span className={styles.dim}>default</span>}</dd>
            </dl>
            <WorkloadHistory key={detail.agent.id} conn={conn} agent={detail.agent} />
            <Subtitle2>Recent workload captures</Subtitle2>
            {!detail.results.some(r => r.capture_id) ? <Caption1>No downloadable captures. Configure a trusted workload directory or artifact on the agent.</Caption1> : <>
              <label><input type="checkbox" checked={online} onChange={e => setOnline(e.target.checked)} />
                Send package versions to OSV and CVE IDs to FIRST. Check CISA KEV.</label>
              {captureError && <Text role="alert">{captureError}</Text>}
              {detail.results.filter(r => r.capture_id).map(row =>
                <div className={styles.head} key={row.capture_id}>
                  <Text>{row.payload.target?.process} (PID {row.payload.target?.pid}) · {timeAgo(row.ts)}</Text>
                  <Caption1 style={{ overflowWrap: "anywhere" }}>{row.payload.evidence_hash}</Caption1>
                  <Button disabled={busy} onClick={() => openCapture(row, false)}>Download capture</Button>
                  <Button disabled={busy} onClick={() => openCapture(row, true)}>Analyze workload</Button>
                </div>)}
            </>}

            {isAdmin ? (
              <div className={styles.actions}>
                <Dialog>
                  <DialogTrigger disableButtonEnhancement><Button>Request upgrade</Button></DialogTrigger>
                  <DialogSurface>
                    <DialogBody>
                      <DialogTitle>Request agent upgrade</DialogTitle>
                      <DialogContent>
                        <Caption1>Staging requires a locally approved wheel and digest. A supervisor installs the release.</Caption1>
                        <Field label="Target version"><Input value={upVer} onChange={(_, d) => setUpVer(d.value)} placeholder="e.g. 0.2.0" /></Field>
                      </DialogContent>
                      <DialogActions>
                        <DialogTrigger disableButtonEnhancement><Button appearance="secondary">Cancel</Button></DialogTrigger>
                        <DialogTrigger disableButtonEnhancement>
                          <Button appearance="primary" disabled={!upVer.trim()} onClick={() => { act(() => upgradeAgent(conn, detail.agent.id, upVer.trim())); setUpVer(""); }}>Request</Button>
                        </DialogTrigger>
                      </DialogActions>
                    </DialogBody>
                  </DialogSurface>
                </Dialog>
                <Dialog>
                  <DialogTrigger disableButtonEnhancement><Button>Remove agent</Button></DialogTrigger>
                  <DialogSurface>
                    <DialogBody>
                      <DialogTitle>Remove {detail.agent.name}?</DialogTitle>
                      <DialogContent>It will stop appearing in the fleet. If it is still running it will re-enroll on its next heartbeat.</DialogContent>
                      <DialogActions>
                        <DialogTrigger disableButtonEnhancement><Button appearance="secondary">Cancel</Button></DialogTrigger>
                        <DialogTrigger disableButtonEnhancement>
                          <Button appearance="primary" onClick={() => { act(() => removeAgent(conn, detail.agent.id)); setSelected(null); }}>Remove</Button>
                        </DialogTrigger>
                      </DialogActions>
                    </DialogBody>
                  </DialogSurface>
                </Dialog>
              </div>
            ) : (
              <Caption1 className={styles.dim} style={{ display: "block", marginTop: tokens.spacingVerticalM }}>Read-only access.</Caption1>
            )}
          </>
        )}
      </Card>
    </div>
  );
}
