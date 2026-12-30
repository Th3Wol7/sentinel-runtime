import { useEffect, useState } from "react";
import { Button, Select } from "@fluentui/react-components";
import { post } from "../local";
import { readReview, Review } from "../review";

function save(report: Review) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: "application/json" }));
  a.download = "sentinel-computer.json";
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

function reference(id: string) {
  return <a key={id} target="_blank" rel="noreferrer" href={/^CVE-\d+-\d+$/.test(id)
    ? "https://nvd.nist.gov/vuln/detail/" + id : "https://osv.dev/vulnerability/" + encodeURIComponent(id)}>{id} </a>;
}

export default function Workstation({ token }: { token: string }) {
  const [report, setReport] = useState<Review>({ state: "Ready" });
  const [request, send] = useState<{ action: "status" | "start" | "stop" }>({ action: "status" });
  const [filter, select] = useState("review");
  const [error, fail] = useState("");
  const [busy, pending] = useState(true);
  useEffect(() => {
    let closed = false;
    let timer: number | undefined;
    async function load(action: string) {
      try {
        const next = readReview(await post(token, "review", { action }));
        if (closed) return;
        setReport(next);
        fail("");
        if (next.state === "Scanning") timer = window.setTimeout(() => load("status"), 3000);
      } catch (err) {
        if (!closed) fail(err instanceof Error ? err.message : "Scan unavailable");
      } finally {
        if (!closed) pending(false);
      }
    }
    void load(request.action);
    return () => { closed = true; window.clearTimeout(timer); };
  }, [request, token]);

  const active = report.state === "Scanning";
  const data = "rows" in report ? report : null;
  const rows = data?.rows.filter(r => filter === "all" || (filter === "review" && r.priority !== "Observed")
    || (filter === "peers" && r.peers.length) || (filter === "listed" && r.peers.some(p => p.listed))
    || (filter === "products" && r.info.product)) ?? [];
  return <section className="pc-review" aria-label="Computer scan">
    <div className="pc-bar">
      <Button appearance="primary" disabled={busy} onClick={() => {
        pending(true);
        send({ action: error ? "status" : active ? "stop" : "start" });
      }}>{error ? "Retry status" : active ? "Stop scan" : "Scan this computer"}</Button>
      {report.state !== "Ready" && <span role="status">{report.state} · {report.samples} / 61 samples</span>}
      {data && <Button onClick={() => save(data)}>Save report (JSON)</Button>}
    </div>
    <p>Five minutes of TCP and process samples. Checks public peers locally against Spamhaus DROP.
      Sends supported product names and versions to NVD or OSV. No automatic changes.
      A new scan replaces this session’s report.</p>
    {error && <p role="alert">{error}</p>}
    {data && <>
      <div className="pc-stats">
        <div><strong>{data.rows.length}</strong>Process instances</div>
        <div><strong>{new Set(data.rows.filter(r => r.info.advisory).map(r => r.info.product + " " + r.info.version)).size}</strong>Affected versions</div>
        <div><strong>{data.network ? data.public : "?"}</strong>Distinct public IPs</div>
        <div><strong>{data.checked ? data.matches : "?"}</strong>Listed IPs</div>
      </div>
      <p>Through {new Date(data.at).toLocaleString()} · TCP available in {data.network}/{data.samples} samples ·
        lists checked in {data.checked}/{data.samples} · {data.skipped} skipped process observations.
        Exports include IPs and process names.</p>
      {data.checked !== data.samples && <p role="alert">Network reputation coverage incomplete.</p>}
      {data.warnings.map(w => <p key={w}>{w}</p>)}
      <details><summary>Network sources and Docker port mappings ({data.containers.length})</summary>
        {data.sources.map(s => <p key={s.sha256}>{s.records} prefixes published {s.published} · SHA-256 {s.sha256}</p>)}
        {data.containers.map((line, i) => <p key={i}>{line}</p>)}
      </details>
      <div className="pc-bar">
        <Select aria-label="Filter scan findings" value={filter} onChange={e => select(e.target.value)}>
          <option value="review">Needs review</option><option value="products">Identified products</option>
          <option value="peers">Public TCP peers</option><option value="listed">DROP matches</option>
          <option value="all">All observations</option>
        </Select>
        <span>{rows.length} results · {data.rows.filter(r => !r.info.status || r.info.status === "Unchecked").length} unchecked</span>
      </div>
      <p>Verify the vendor and version before updating. A listener or allow rule alone cannot establish internet access.
        A listed peer needs investigation. A missing match cannot establish safety.</p>
      <div className="pc-findings">
        {rows.map(r => <details key={r.pid + "/" + r.started + "/" + r.name}>
          <summary><b>{r.priority}</b> · {r.info.product || r.name} {r.info.version} · PID {r.pid}
            {r.reasons.length > 0 && " · " + r.reasons.join(", ")}</summary>
          <p>{r.name} started {r.started} · observed {r.first} to {r.last}</p>
          {r.info.product ? <>
            <p>{r.info.source} · {r.info.cpe || r.info.origin || r.info.product} {r.info.release}</p>
            {r.info.advisory && <p>Publisher version match · {r.info.condition} · {reference(r.info.advisory)}. Confirm configuration and update.</p>}
            <p>{r.info.status} · {r.info.ids?.length || 0} candidates. Check applicability before acting.</p>
            {!!r.info.ids?.length && <details><summary>Review advisory references</summary>{r.info.ids.map(reference)}</details>}
            <p>Back up data and review dependencies before installing. Restart the app and rescan.
              {r.info.command?.startsWith("winget show") && " Choose a compatible database patch from the versions shown."}</p>
            {r.info.command ? <>
              <p>In the repository terminal, run</p>
              <code>python start.py --update {r.pid} {r.started}</code>
              <p>Package manager action</p>
              <code>{r.info.command}</code>
            </> : <p>Use the publisher’s updater.</p>}
          </> : <p>Version unchecked. Review the publisher’s update guidance.</p>}
          {!!r.listeners.length && <p>All interfaces · TCP {r.listeners.join(", ")}. Restrict local services to loopback.</p>}
          {!!r.loopback.length && <p>Loopback · TCP {r.loopback.join(", ")}</p>}
          {r.rules.map(rule => <p key={rule}>{rule}</p>)}
          {r.peers.map(p => <p key={p.ip + "/" + p.port}>{p.ip} · port {p.port} · {p.first} to {p.last}
            {p.listed && <b> DROP {p.listed}</b>}</p>)}
        </details>)}
      </div>
    </>}
  </section>;
}
