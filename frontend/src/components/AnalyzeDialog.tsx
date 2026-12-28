import { useRef, useState } from "react";
import {
  makeStyles, tokens,
  Dialog, DialogSurface, DialogBody, DialogTitle, DialogContent, DialogActions, DialogTrigger,
  Button, Field, Switch, Spinner, Caption1, MessageBar, MessageBarBody,
} from "@fluentui/react-components";
import { ArrowUpload16Regular, ScanType20Regular } from "@fluentui/react-icons";
import { analyzeCapture, loadConn } from "../api";
import { Finding, Recovered } from "../data";
import { useNotify } from "../toast";

const useStyles = makeStyles({
  content: { display: "flex", flexDirection: "column", gap: tokens.spacingVerticalL, minWidth: "420px", maxWidth: "92vw" },
  pick: { justifyContent: "flex-start", maxWidth: "100%", overflow: "hidden", textOverflow: "ellipsis" },
  dim: { color: tokens.colorNeutralForeground3 },
});

export function AnalyzeDialog({ onFindings, children, open: openProp, onOpenChange }: {
  onFindings: (f: Finding[], source: string, recovered: Recovered, id: string) => void;
  children?: React.ReactElement; // the trigger button (omit for controlled use)
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
}) {
  const styles = useStyles();
  const conn = loadConn();
  const notify = useNotify();
  const [openState, setOpenState] = useState(false);
  const open = openProp ?? openState;
  const setOpen = (v: boolean) => (onOpenChange ? onOpenChange(v) : setOpenState(v));
  const [capture, setCapture] = useState<File | null>(null);
  const [source, setSource] = useState<File | null>(null);
  const [online, setOnline] = useState(false);
  const [busy, setBusy] = useState(false);
  const capRef = useRef<HTMLInputElement>(null);
  const srcRef = useRef<HTMLInputElement>(null);

  async function run() {
    if (!conn || !capture) return;
    setBusy(true);
    try {
      const r = await analyzeCapture(conn, capture, { online, source });
      const f = r.findings as Finding[];
      onFindings(f, capture.name, (r.recovered ?? null) as Recovered, r.id);
      setOpen(false);
      notify({
        intent: "success",
        title: r.mode === "report" ? "Unverified import" : r.metadata?.attribution === "missing"
          ? "No target attribution" : r.metadata?.coverage === "partial" ? "Partial coverage" : "Analysis complete",
        body: `Processed ${capture.name} (${r.mode})` +
          (r.reachability ? ", reachability analyzed" : "") + (online ? ", live feeds" : "") +
          ` - ${f.length} vulnerable ${f.length === 1 ? "package" : "packages"}.`,
      });
    } catch (e) {
      notify({ intent: "error", title: "Analysis failed", body: (e as Error).message });
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={(_, d) => setOpen(d.open)}>
      {children ? <DialogTrigger disableButtonEnhancement>{children}</DialogTrigger> : <></>}
      <DialogSurface>
        <DialogBody>
          <DialogTitle>Analyze a capture</DialogTitle>
          <DialogContent className={styles.content}>
            {!conn && (
              <MessageBar intent="warning"><MessageBarBody>Sign in on the Fleet screen to analyze on the server.</MessageBarBody></MessageBar>
            )}
            <Field label="Memory capture" hint="A core dump, Windows minidump, /proc maps file, or a module snapshot (JSON).">
              <input ref={capRef} type="file" accept=".json,.dmp,.core,.bin,.map,.maps,.dump" style={{ display: "none" }}
                     onChange={(e) => setCapture(e.target.files?.[0] ?? null)} />
              <Button className={styles.pick} icon={<ArrowUpload16Regular />} onClick={() => capRef.current?.click()}>
                {capture ? capture.name : "Choose a capture…"}
              </Button>
            </Field>
            <Field label="Application source (optional)" hint="Upload a .zip or .tar.gz of the app to analyze reachability - which vulnerable code is actually reached.">
              <input ref={srcRef} type="file" accept=".zip,.tar,.tar.gz,.tgz,.gz" style={{ display: "none" }}
                     onChange={(e) => setSource(e.target.files?.[0] ?? null)} />
              <Button className={styles.pick} icon={<ArrowUpload16Regular />} onClick={() => srcRef.current?.click()}>
                {source ? source.name : "Choose source archive…"}
              </Button>
              {source && <Caption1 className={styles.dim}><a onClick={() => setSource(null)} style={{ cursor: "pointer" }}>remove</a></Caption1>}
            </Field>
            <Switch checked={online} onChange={(_, d) => setOnline(d.checked)}
                    label="Use live feeds (OSV · EPSS · CISA KEV) instead of the bundled feed" />
          </DialogContent>
          <DialogActions>
            <DialogTrigger disableButtonEnhancement><Button appearance="secondary">Cancel</Button></DialogTrigger>
            <Button appearance="primary" disabled={!conn || !capture || busy}
                    icon={busy ? <Spinner size="tiny" /> : <ScanType20Regular />} onClick={run}>
              {busy ? "Analyzing…" : "Analyze"}
            </Button>
          </DialogActions>
        </DialogBody>
      </DialogSurface>
    </Dialog>
  );
}
