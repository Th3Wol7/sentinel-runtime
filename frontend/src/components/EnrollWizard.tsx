import { useEffect, useRef, useState } from "react";
import {
  makeStyles, tokens, shorthands,
  Dialog, DialogSurface, DialogBody, DialogTitle, DialogContent, DialogActions, DialogTrigger,
  Button, TabList, Tab, Spinner, Text, Body1, Caption1, MessageBar, MessageBarBody, Badge,
} from "@fluentui/react-components";
import { Copy16Regular, CheckmarkCircle20Filled } from "@fluentui/react-icons";
import { Agent, Conn, enrollInfo, listAgents } from "../api";
import { useNotify } from "../toast";

const useStyles = makeStyles({
  content: { display: "flex", flexDirection: "column", gap: tokens.spacingVerticalM, minWidth: "520px", maxWidth: "92vw" },
  code: { position: "relative", fontFamily: tokens.fontFamilyMonospace, fontSize: tokens.fontSizeBase200, backgroundColor: tokens.colorNeutralBackground3, ...shorthands.padding(tokens.spacingVerticalM, tokens.spacingHorizontalM), borderRadius: tokens.borderRadiusMedium, whiteSpace: "pre-wrap", wordBreak: "break-all" },
  copy: { position: "absolute", top: tokens.spacingVerticalS, right: tokens.spacingHorizontalS },
  dim: { color: tokens.colorNeutralForeground3 },
  wait: { display: "flex", flexDirection: "column", alignItems: "center", gap: tokens.spacingVerticalM, ...shorthands.padding(tokens.spacingVerticalXXL, "0") },
  ok: { display: "flex", alignItems: "center", gap: tokens.spacingHorizontalS, color: tokens.colorPaletteGreenForeground1 },
});

function Snippet({ text }: { text: string }) {
  const styles = useStyles();
  const notify = useNotify();
  return (
    <div className={styles.code}>
      <Button className={styles.copy} size="small" appearance="subtle" icon={<Copy16Regular />}
              onClick={() => navigator.clipboard?.writeText(text).then(() => notify({ intent: "success", title: "Copied" }))}>Copy</Button>
      {text}
    </div>
  );
}

export function EnrollWizard({ conn, onEnrolled, children }: {
  conn: Conn; onEnrolled?: () => void; children: React.ReactElement;
}) {
  const styles = useStyles();
  const [open, setOpen] = useState(false);
  const [step, setStep] = useState<1 | 2 | 3>(1);
  const [method, setMethod] = useState("cli");
  const [token, setToken] = useState<string>("");
  const [err, setErr] = useState<string | null>(null);
  const [newAgent, setNewAgent] = useState<Agent | null>(null);
  const baseline = useRef<Set<string>>(new Set());

  useEffect(() => {
    if (!open) { setStep(1); setNewAgent(null); setErr(null); return; }
    enrollInfo(conn).then((d) => setToken(d.enroll_token)).catch((e: Error) => setErr(e.message));
    listAgents(conn).then((a) => (baseline.current = new Set(a.map((x) => x.id)))).catch(() => {});
  }, [open, conn]);

  // Poll for the agent to check in while on the "waiting" step.
  useEffect(() => {
    if (!open || step !== 2) return;
    const id = window.setInterval(() => {
      listAgents(conn).then((a) => {
        const fresh = a.find((x) => !baseline.current.has(x.id));
        if (fresh) { setNewAgent(fresh); setStep(3); onEnrolled?.(); }
      }).catch(() => {});
    }, 2500);
    return () => window.clearInterval(id);
  }, [open, step, conn, onEnrolled]);

  const server = conn.server;
  const cli = `# On the target host (Linux, or Windows with Python):\npip install sentinel-agent\nsentinel-agent enroll --server ${server} --token ${token || "<enroll-token>"}\nsentinel-agent run        # heartbeat + periodic runtime scan`;
  const docker = `docker run -d --name sentinel-agent --pid=host \\\n  -e SENTINEL_SERVER=${server} \\\n  -e SENTINEL_ENROLL_TOKEN=${token || "<enroll-token>"} \\\n  ghcr.io/th3wol7/sentinel-agent:latest`;

  return (
    <Dialog open={open} onOpenChange={(_, d) => setOpen(d.open)}>
      <DialogTrigger disableButtonEnhancement>{children}</DialogTrigger>
      <DialogSurface>
        <DialogBody>
          <DialogTitle>Enroll an agent</DialogTitle>
          <DialogContent className={styles.content}>
            {err && <MessageBar intent="error"><MessageBarBody>{err}</MessageBarBody></MessageBar>}

            {step === 1 && (
              <>
                <Body1 className={styles.dim}>Run one of these on the host you want to monitor. It enrolls with this control plane and starts reporting what it has loaded.</Body1>
                <TabList selectedValue={method} onTabSelect={(_, d) => setMethod(d.value as string)}>
                  <Tab value="cli">Host (CLI)</Tab>
                  <Tab value="docker">Docker</Tab>
                </TabList>
                <Snippet text={method === "cli" ? cli : docker} />
                <Caption1 className={styles.dim}>The enroll token is a shared secret - keep it private. Each agent receives its own per-agent token on enrollment.</Caption1>
              </>
            )}

            {step === 2 && (
              <div className={styles.wait}>
                <Spinner label="Waiting for the agent to check in…" />
                <Caption1 className={styles.dim}>Run the command on the host; this updates automatically when it enrolls.</Caption1>
              </div>
            )}

            {step === 3 && newAgent && (
              <div className={styles.wait}>
                <div className={styles.ok}><CheckmarkCircle20Filled /><Text weight="semibold">Agent enrolled</Text></div>
                <Badge appearance="tint" color="success">{newAgent.name}</Badge>
                <Caption1 className={styles.dim}>It's now in the fleet and reporting. You can enroll more, or close this.</Caption1>
              </div>
            )}
          </DialogContent>
          <DialogActions>
            <DialogTrigger disableButtonEnhancement><Button appearance="secondary">Close</Button></DialogTrigger>
            {step === 1 && <Button appearance="primary" onClick={() => setStep(2)}>I've run it - watch for check-in</Button>}
            {step === 2 && <Button appearance="secondary" onClick={() => setStep(1)}>Back to command</Button>}
            {step === 3 && <Button appearance="primary" onClick={() => { if (newAgent) baseline.current.add(newAgent.id); setNewAgent(null); setStep(1); }}>Enroll another</Button>}
          </DialogActions>
        </DialogBody>
      </DialogSurface>
    </Dialog>
  );
}
