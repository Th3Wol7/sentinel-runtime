import { useEffect, useState } from "react";
import { Button, Select } from "@fluentui/react-components";
import { installedScan } from "../local";

type Result = Awaited<ReturnType<typeof installedScan>>;

export default function InstalledScan({ token }: { token: string }) {
  const [result, setResult] = useState<Result>();
  const [online, setOnline] = useState(false);
  const [filter, setFilter] = useState("All");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const active = result?.state === "Scanning";

  useEffect(() => {
    if (busy || error || (result && !active)) return;
    let ignore = false;
    const timer = setTimeout(() => {
      installedScan(token, "status").then(value => { if (!ignore) setResult(value); })
        .catch(e => { if (!ignore) setError(String(e)); });
    }, result ? 5000 : 0);
    return () => { ignore = true; clearTimeout(timer); };
  }, [token, result, active, busy, error]);

  async function request(action: "start" | "stop" | "status") {
    setBusy(true);
    setError("");
    if (action === "start") setFilter("All");
    try { setResult(await installedScan(token, action, online)); }
    catch (e) { setError(String(e)); }
    finally { setBusy(false); }
  }

  const rows = result?.rows ?? [];
  const choices = ["All", "Running", "Update", "Review", "No matches", "Unchecked"];
  const matches = (choice: string) => rows.filter(r => choice === "All" ||
    (choice === "Running" ? r.running.length > 0 : r.action === choice));
  return <section aria-label="Installed vulnerability scan">
    <div className="pc-bar">
      <Button appearance="primary" disabled={busy || active} onClick={() => request("start")}>Scan all</Button>
      {active && <Button disabled={busy} onClick={() => request("stop")}>Stop scan</Button>}
      <label><input type="checkbox" checked={online} disabled={busy || active}
        onChange={e => setOnline(e.target.checked)} /> Include live NVD checks</label>
      {busy && <span role="status">Reading scan…</span>}
    </div>
    <p>Scans a fresh inventory including hidden components, running apps first. Local rules cover selected products.
      Live checks send product names, versions or identifiers to NVD and can take hours.</p>
    {error && <p role="alert">{error} <Button onClick={() => request("status")}>Reconnect</Button></p>}
    {result && result.state !== "Ready" && <>
      <div className="pc-bar">
        <strong role="status">{result.state} · {result.done} of {rows.length} processed · {matches("Update").length} update
          · {matches("Review").length} review · {matches("Unchecked").length} unchecked</strong>
        <Select aria-label="Filter scan results" value={filter} onChange={e => setFilter(e.target.value)}>
          {choices.map(c => <option key={c} value={c}>{c} ({matches(c).length})</option>)}
        </Select>
      </div>
      {result.warnings.map(w => <p key={w} role="alert">{w}</p>)}
      <p>{result.live ? "Local rules and NVD" : "Local rules only"} · {new Date(result.started).toLocaleString()}.
        {" "}Unchecked versions have no verdict. {result.live ? "No matches does not establish safety." :
          "Enable live NVD checks and scan again for broader coverage."}</p>
      {filter === "Update" ? <p>{String(result.guidance.Update)}</p> :
        !!matches("Update").length && <Button onClick={() => setFilter("Update")}>Show update or removal guidance</Button>}
      <div className="pc-scan-results" key={filter}>
        {matches(filter).map(row => <details key={JSON.stringify([row.name, row.publisher, row.version])} className="pc-record">
          <summary><strong>{row.action}</strong> · {row.name} · {row.version || "Version unknown"}
            {row.running.length > 0 && <span className="pc-live">Running</span>}</summary>
          <p>{row.publisher || "Unknown publisher"} · {row.reason}</p>
          {filter !== "Update" && <p>{String(result.guidance[row.action])}</p>}
          {row.running.map(p => <p key={p.pid}>{p.executable} · PID {p.pid} · {p.started} · {p.method}</p>)}
          {row.cpe && <code>{row.cpe}</code>}
          {row.ids.map(id => <a key={id} href={"https://nvd.nist.gov/vuln/detail/" + encodeURIComponent(id)}
            target="_blank" rel="noreferrer">{id} </a>)}
        </details>)}
        {!matches(filter).length && <p>No results in this category.</p>}
      </div>
      <h3>Registration browser</h3>
    </>}
  </section>;
}
