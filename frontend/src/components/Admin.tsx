import { useCallback, useEffect, useState } from "react";
import {
  makeStyles, tokens, shorthands,
  Card, Field, Input, Button, Dropdown, Option, Badge, Divider, Text, Title3, Subtitle2, Body1, Caption1, Tab, TabList, Spinner,
  Table, TableHeader, TableRow, TableHeaderCell, TableBody, TableCell, MessageBar, MessageBarBody,
  Dialog, DialogSurface, DialogBody, DialogTitle, DialogContent, DialogActions, DialogTrigger,
} from "@fluentui/react-components";
import { PersonAdd16Regular, Delete16Regular, Key16Regular, ShieldKeyhole16Regular } from "@fluentui/react-icons";
import {
  ApiKey, AuditEntry, Role, User, loadConn, timeAgo,
  createUser, deleteUser, setPassword, listUsers, listApiKeys, createApiKey, deleteApiKey, listAudit,
  mfaSetup, mfaEnable, mfaDisable,
} from "../api";
import { useNotify } from "../toast";

const useStyles = makeStyles({
  module: { display: "grid", gridTemplateColumns: "200px minmax(0, 1fr)", gap: tokens.spacingHorizontalXL, alignItems: "start", marginTop: tokens.spacingVerticalL },
  nav: { position: "sticky", top: 0 },
  pane: { maxWidth: "860px" },
  form: { display: "flex", gap: tokens.spacingHorizontalS, alignItems: "end", flexWrap: "wrap", marginTop: tokens.spacingVerticalM },
  mono: { fontFamily: tokens.fontFamilyMonospace, fontVariantNumeric: "slashed-zero", wordBreak: "break-all" },
  dim: { color: tokens.colorNeutralForeground3 },
  secret: { ...shorthands.padding(tokens.spacingVerticalS, tokens.spacingHorizontalM), backgroundColor: tokens.colorNeutralBackground3, borderRadius: tokens.borderRadiusMedium, marginTop: tokens.spacingVerticalS },
  full: { gridColumn: "1 / -1" },
});

const roleWord = (r: Role) => (r === "admin" ? "Administrator" : "Viewer");

export function Admin() {
  const styles = useStyles();
  const conn = loadConn();
  const notify = useNotify();
  const [users, setUsers] = useState<User[]>([]);
  const [keys, setKeys] = useState<ApiKey[]>([]);
  const [audit, setAudit] = useState<AuditEntry[]>([]);
  const [nuName, setNuName] = useState(""); const [nuPass, setNuPass] = useState(""); const [nuRole, setNuRole] = useState<Role>("viewer");
  const [kName, setKName] = useState(""); const [kRole, setKRole] = useState<Role>("viewer"); const [newKey, setNewKey] = useState<string | null>(null);
  const [mfaSecret, setMfaSecret] = useState<string | null>(null); const [mfaCode, setMfaCode] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [section, setSection] = useState("operators");
  const [loaded, setLoaded] = useState(false);

  const isAdmin = conn?.role === "admin";

  const refresh = useCallback(() => {
    if (!conn || !isAdmin) return;
    Promise.all([listUsers(conn), listApiKeys(conn), listAudit(conn)])
      .then(([u, k, a]) => { setUsers(u); setKeys(k); setAudit(a); setErr(null); })
      .catch((e: Error) => setErr(e.message))
      .finally(() => setLoaded(true));
  }, [conn, isAdmin]);

  useEffect(() => { refresh(); }, [refresh]);

  const act = (p: Promise<unknown>, ok: string) =>
    p.then(() => { notify({ intent: "success", title: ok }); refresh(); })
     .catch((e: Error) => notify({ intent: "error", title: "Failed", body: e.message }));

  if (!conn) return <Card style={{ maxWidth: 520 }}><Title3 block>Administration</Title3><Body1 className={styles.dim}>Sign in on the Fleet screen.</Body1></Card>;
  if (!isAdmin) return <Card style={{ maxWidth: 520 }}><Title3 block>Administration</Title3><Body1 className={styles.dim}>Administrator access required. You are signed in as a viewer.</Body1></Card>;

  return (
    <div>
      <Caption1 className={styles.dim}>Accounts, API keys, two-factor, and the audit trail.</Caption1>
      {err && <MessageBar intent="error" style={{ margin: `${tokens.spacingVerticalM} 0` }}><MessageBarBody>{err}</MessageBarBody></MessageBar>}

      {!loaded ? (
        <div style={{ display: "flex", justifyContent: "center", padding: tokens.spacingVerticalXXL }}><Spinner label="Loading…" /></div>
      ) : (
      <div className={styles.module}>
        <TabList className={styles.nav} vertical selectedValue={section} onTabSelect={(_, d) => setSection(d.value as string)}>
          <Tab value="operators">Operators</Tab>
          <Tab value="keys">API keys</Tab>
          <Tab value="mfa">Two-factor</Tab>
          <Tab value="audit">Audit log</Tab>
        </TabList>
        <div className={styles.pane}>

        {section === "operators" && (
        <Card>
          <Subtitle2 block>Operators</Subtitle2>
          <Table size="small" style={{ marginTop: tokens.spacingVerticalM }}>
            <TableHeader><TableRow><TableHeaderCell>Username</TableHeaderCell><TableHeaderCell>Role</TableHeaderCell><TableHeaderCell /></TableRow></TableHeader>
            <TableBody>
              {users.map((u) => (
                <TableRow key={u.username}>
                  <TableCell><Text weight="semibold">{u.username}</Text></TableCell>
                  <TableCell><Badge appearance="outline" color={u.role === "admin" ? "brand" : "informative"}>{roleWord(u.role)}</Badge></TableCell>
                  <TableCell style={{ textAlign: "right" }}>
                    <ResetPasswordDialog onSet={(pw) => act(setPassword(conn, u.username, pw), `Password reset for ${u.username}`)} />
                    <Button size="small" appearance="subtle" icon={<Delete16Regular />} aria-label="Delete"
                            onClick={() => act(deleteUser(conn, u.username), `Removed ${u.username}`)} />
                  </TableCell>
                </TableRow>
              ))}
              {users.length === 0 && <TableRow><TableCell colSpan={3}><Caption1 className={styles.dim}>No operators.</Caption1></TableCell></TableRow>}
            </TableBody>
          </Table>
          <Divider style={{ margin: `${tokens.spacingVerticalL} 0 0` }} />
          <div className={styles.form}>
            <Field label="Username"><Input value={nuName} onChange={(_, d) => setNuName(d.value)} /></Field>
            <Field label="Password"><Input type="password" value={nuPass} onChange={(_, d) => setNuPass(d.value)} /></Field>
            <Field label="Role"><Dropdown value={roleWord(nuRole)} selectedOptions={[nuRole]} onOptionSelect={(_, d) => setNuRole(d.optionValue as Role)}><Option value="viewer">Viewer</Option><Option value="admin">Administrator</Option></Dropdown></Field>
            <Button icon={<PersonAdd16Regular />} disabled={!nuName || !nuPass}
                    onClick={() => { act(createUser(conn, nuName, nuPass, nuRole), `Added ${nuName}`); setNuName(""); setNuPass(""); }}>Add</Button>
          </div>
        </Card>
        )}

        {section === "keys" && (
        <Card>
          <Subtitle2 block>API keys</Subtitle2>
          <Caption1 className={styles.dim}>Long-lived keys for scripts and CI. Shown once on creation.</Caption1>
          {newKey && (
            <MessageBar intent="success" style={{ marginTop: tokens.spacingVerticalS }}>
              <MessageBarBody><div>Copy this key now - it won't be shown again:</div><div className={styles.mono}>{newKey}</div></MessageBarBody>
            </MessageBar>
          )}
          <Table size="small" style={{ marginTop: tokens.spacingVerticalM }}>
            <TableHeader><TableRow><TableHeaderCell>Name</TableHeaderCell><TableHeaderCell>Role</TableHeaderCell><TableHeaderCell>Last used</TableHeaderCell><TableHeaderCell /></TableRow></TableHeader>
            <TableBody>
              {keys.map((k) => (
                <TableRow key={k.id}>
                  <TableCell><Text weight="semibold">{k.name}</Text> <Caption1 className={styles.dim}>({k.id})</Caption1></TableCell>
                  <TableCell><Badge appearance="outline">{roleWord(k.role)}</Badge></TableCell>
                  <TableCell><Caption1>{timeAgo(k.last_used)}</Caption1></TableCell>
                  <TableCell style={{ textAlign: "right" }}>
                    <Button size="small" appearance="subtle" icon={<Delete16Regular />} aria-label="Revoke"
                            onClick={() => act(deleteApiKey(conn, k.id), `Revoked ${k.name}`)} />
                  </TableCell>
                </TableRow>
              ))}
              {keys.length === 0 && <TableRow><TableCell colSpan={4}><Caption1 className={styles.dim}>No API keys.</Caption1></TableCell></TableRow>}
            </TableBody>
          </Table>
          <Divider style={{ margin: `${tokens.spacingVerticalL} 0 0` }} />
          <div className={styles.form}>
            <Field label="Name"><Input value={kName} onChange={(_, d) => setKName(d.value)} /></Field>
            <Field label="Role"><Dropdown value={roleWord(kRole)} selectedOptions={[kRole]} onOptionSelect={(_, d) => setKRole(d.optionValue as Role)}><Option value="viewer">Viewer</Option><Option value="admin">Administrator</Option></Dropdown></Field>
            <Button icon={<Key16Regular />} disabled={!kName}
                    onClick={() => createApiKey(conn, kName, kRole).then((r) => { setNewKey(r.key); setKName(""); refresh(); notify({ intent: "success", title: "API key created" }); }).catch((e: Error) => notify({ intent: "error", title: "Failed", body: e.message }))}>
              Create key
            </Button>
          </div>
        </Card>
        )}

        {section === "mfa" && (
        <Card>
          <Subtitle2 block>Two-factor (TOTP)</Subtitle2>
          <Caption1 className={styles.dim}>Protect your own account with an authenticator app.</Caption1>
          <div style={{ display: "flex", gap: tokens.spacingHorizontalS, marginTop: tokens.spacingVerticalM, flexWrap: "wrap", alignItems: "end" }}>
            <Button icon={<ShieldKeyhole16Regular />} onClick={() => mfaSetup(conn).then((r) => setMfaSecret(r.secret)).catch((e: Error) => notify({ intent: "error", title: "Failed", body: e.message }))}>Set up</Button>
            <Field label="6-digit code"><Input inputMode="numeric" value={mfaCode} onChange={(_, d) => setMfaCode(d.value)} /></Field>
            <Button disabled={!mfaCode} onClick={() => act(mfaEnable(conn, mfaCode), "Two-factor enabled")}>Enable</Button>
            <Button disabled={!mfaCode} onClick={() => act(mfaDisable(conn, mfaCode), "Two-factor disabled")}>Disable</Button>
          </div>
          {mfaSecret && <div className={styles.secret}><Caption1 className={styles.dim}>Add this secret to your authenticator, then enter a code to enable:</Caption1><div className={styles.mono}>{mfaSecret}</div></div>}
        </Card>
        )}

        {section === "audit" && (
        <Card>
          <Subtitle2 block>Audit log</Subtitle2>
          <Caption1 className={styles.dim}>Every administrative action, newest first.</Caption1>
          <Table size="small" style={{ marginTop: tokens.spacingVerticalM }}>
            <TableHeader><TableRow><TableHeaderCell>When</TableHeaderCell><TableHeaderCell>Actor</TableHeaderCell><TableHeaderCell>Action</TableHeaderCell><TableHeaderCell>Target</TableHeaderCell></TableRow></TableHeader>
            <TableBody>
              {audit.map((a, i) => (
                <TableRow key={i}>
                  <TableCell><Caption1>{timeAgo(a.ts)}</Caption1></TableCell>
                  <TableCell>{a.actor}</TableCell>
                  <TableCell><Badge appearance="tint">{a.action.replace(/_/g, " ")}</Badge></TableCell>
                  <TableCell><Caption1 className={styles.dim}>{a.target}</Caption1></TableCell>
                </TableRow>
              ))}
              {audit.length === 0 && <TableRow><TableCell colSpan={4}><Caption1 className={styles.dim}>No audit entries yet.</Caption1></TableCell></TableRow>}
            </TableBody>
          </Table>
        </Card>
        )}
        </div>
      </div>
      )}
    </div>
  );
}

function ResetPasswordDialog({ onSet }: { onSet: (pw: string) => void }) {
  const [pw, setPw] = useState("");
  return (
    <Dialog>
      <DialogTrigger disableButtonEnhancement><Button size="small" appearance="subtle" icon={<Key16Regular />} aria-label="Reset password" /></DialogTrigger>
      <DialogSurface>
        <DialogBody>
          <DialogTitle>Reset password</DialogTitle>
          <DialogContent><Field label="New password"><Input type="password" value={pw} onChange={(_, d) => setPw(d.value)} /></Field></DialogContent>
          <DialogActions>
            <DialogTrigger disableButtonEnhancement><Button appearance="secondary">Cancel</Button></DialogTrigger>
            <DialogTrigger disableButtonEnhancement><Button appearance="primary" disabled={!pw} onClick={() => { onSet(pw); setPw(""); }}>Set password</Button></DialogTrigger>
          </DialogActions>
        </DialogBody>
      </DialogSurface>
    </Dialog>
  );
}
