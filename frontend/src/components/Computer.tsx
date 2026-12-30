import { useEffect, useState } from "react";
import { Button, Input, Select } from "@fluentui/react-components";
import { ArrowSync20Regular, FolderOpen20Regular, Search20Regular } from "@fluentui/react-icons";
import { Analysis } from "../data";
import { summarizeHar } from "../har";
import Workstation from "./Workstation";
import InstalledScan from "./InstalledScan";
import { registrationGroups } from "../registrations";
import { advisories, capture, installed, nvd, scan, Scan, snapshot, Snapshot, Task } from "../local";
import "../styles/computer.css";

type Props = { token: string; onOpen: (report: Analysis, name: string) => void };
const message = (e: unknown) => e instanceof Error ? e.message : "Local service unavailable";
const identity = (row: Task) => [row.pid, row.started, row.name].join("/");
const matched = (row: Task) => row.peers.some(peer => peer.match || !!peer.listed);
const external = (row: Task) => row.peers.some(peer => peer.public);

export default function Computer(props: Props) {
  const [tab, setTab] = useState<"live" | "files" | "installed" | "requests">("live");
  const [windows, setWindows] = useState(false);
  return <section className="computer">
    <div className="pc-bar">
      <h1>Inspect this computer</h1>
      <div className="pc-switch">
        <button aria-pressed={tab === "live"} onClick={() => setTab("live")}>Running apps</button>
        {windows && <button aria-pressed={tab === "installed"} onClick={() => setTab("installed")}>Installed apps</button>}
        <button aria-pressed={tab === "files"} onClick={() => setTab("files")}>Folder or drive</button>
        <button aria-pressed={tab === "requests"} onClick={() => setTab("requests")}>HTTP requests</button>
      </div>
    </div>
    {tab === "live" && <><Workstation token={props.token} /><Running {...props} setWindows={setWindows} /></>}
    {tab === "files" && <Files token={props.token} />}
    {tab === "installed" && <Installed token={props.token} />}
    {tab === "requests" && <Requests />}
  </section>;
}

function Running({ token, onOpen, setWindows }: Props & { setWindows: (value: boolean) => void }) {
  const [reputation, setReputation] = useState(false);
  const [data, setData] = useState<Snapshot>();
  const [error, setError] = useState("");
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState("");
  const [active, setActive] = useState("");
  const [watch, setWatch] = useState("");
  const [live, setLive] = useState(true);
  const [revision, refresh] = useState(0);
  useEffect(() => {
    let done = false;
    let timer: number;
    async function update() {
      try {
        const result = await snapshot(token, watch, reputation);
        if (!done) { setWindows(result.windows); setData(result); setError(""); }
      } catch (e) {
        if (!done) { setError(message(e)); setData(undefined); setLive(false); }
      }
      if (!done && live) timer = window.setTimeout(update, 5000);
    }
    update();
    return () => { done = true; window.clearTimeout(timer); };
  }, [token, watch, live, revision, reputation, setWindows]);

  async function load(file: File) {
    try {
      if (file.size > 200000) throw new Error("Use a text file under 200 KB.");
      const text = await file.text();
      if (!text.trim()) throw new Error("The IP list is empty.");
      setWatch(text);
    } catch (e) { setError(message(e)); }
  }
  const rows = data?.rows ?? [];
  const selected = rows.find(row => identity(row) === active);
  const visible = rows.filter(row => (row.name.toLowerCase().includes(search.toLowerCase()) || String(row.pid) === search)
    && (!filter || (filter === "public" ? external(row) : filter === "matches" ? matched(row) : row.listeners.length)));
  return <>
    <div className="pc-bar">
      <span>{data ? <>Sampled {new Date(data.at).toLocaleTimeString()} · {data.skipped} skipped
        {data.network ? "" : " · TCP unavailable"}</> : error ? "Snapshot unavailable" : "Reading processes…"}</span>
      <label><input type="checkbox" checked={live} onChange={e => setLive(e.target.checked)} /> Refresh every 5s</label>
      <Button icon={<ArrowSync20Regular />} onClick={() => refresh(n => n + 1)}>Refresh</Button>
    </div>
    {error && <p role="alert">{error}</p>}
    <label><input type="checkbox" checked={reputation} onChange={e => {
      setData(undefined); setReputation(e.target.checked);
    }} /> Check public peers against Spamhaus DROP</label>
    <p>Downloads IPv4 and IPv6 lists. Peer addresses stay local. Listed networks warrant review.
      {" "}<a href="https://www.spamhaus.org/drop/terms/" target="_blank" rel="noreferrer">Feed terms</a></p>
    {reputation && (!data ? <p>Loading lists…</p> : data.sources.length ?
      <details><summary>Network lists active · show publication dates</summary>
        {data.sources.map(source => <p key={source}>{source}</p>)}</details> :
      <p role="alert">Network lists unavailable or expired. Reputation unchecked.</p>)}
    <div className="pc-stats">
      <div><strong>{data ? rows.length : "?"}</strong>Visible processes</div>
      <div><strong>{data?.network ? rows.filter(external).length : "?"}</strong>With public TCP peers</div>
      <div><strong>{data?.network ? rows.filter(r => r.listeners.length).length : "?"}</strong>Listening on all interfaces</div>
      <div><strong>{(watch || data?.sources.length) && data?.network ? rows.filter(matched).length : "—"}</strong>With IP list matches</div>
    </div>
    <div className="pc-grid">
      <div className="pc-panel">
        <div className="pc-bar">
          <Input aria-label="Find a process" contentBefore={<Search20Regular />} placeholder="App name or PID" value={search}
            onChange={(_, d) => setSearch(d.value)} />
          <Select aria-label="Network filter" value={filter} onChange={(_, d) => setFilter(d.value)}>
            <option value="">All processes</option><option value="public">Public TCP peers</option>
            <option value="listeners">All-interface listeners</option><option value="matches">IP list matches</option>
          </Select>
        </div>
        <div className="pc-row pc-heading"><span>Process ({visible.length})</span><span>PID</span><span>TCP peers</span></div>
        <div className="pc-scroll">
          {visible.map(row => <button className="pc-row" key={identity(row)} aria-pressed={row === selected}
            onClick={() => setActive(identity(row))}>
            <span>{row.name}</span><span>{row.pid}</span>
            <span>{matched(row) && <b>Match </b>}{data?.network ? row.peers.length : "?"}</span>
          </button>)}
          {data && !visible.length && <p>No visible process matches these filters.</p>}
        </div>
      </div>
      <div className="pc-panel">
        {selected ? <Details key={active} row={selected} network={!!data?.network} token={token} onOpen={onOpen} />
          : <><h2>{active ? "Process no longer visible" : "Choose a running app"}</h2>
            <p>Select a process to inspect its TCP peers and capture its mapped libraries. Use the PID to distinguish apps with the same name.</p>
            <p>Snapshots can miss short connections and restricted processes. Use a traced run to verify imports and function calls.</p></>}
        <hr />
        <h3>Compare peers with a trusted IP list</h3>
        <p>One IPv4 or IPv6 address per line. Exact matches stay local to this view. A match is a reason to investigate, not a malware verdict.</p>
        {watch ? <Button onClick={() => { setWatch(""); setFilter(""); }}>Remove IP list</Button>
          : <input type="file" aria-label="IP list" accept=".txt" onChange={e => {
            const file = e.target.files?.[0]; if (file) load(file); e.target.value = "";
          }} />}
      </div>
    </div>
  </>;
}

function Details({ token, row, network, onOpen }: Props & { row: Task; network: boolean }) {
  const [result, setResult] = useState<Awaited<ReturnType<typeof capture>>>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function inspect() {
    setBusy(true); setError(""); setResult(undefined);
    try { setResult(await capture(token, row)); }
    catch (e) { setError(message(e)); }
    finally { setBusy(false); }
  }
  function save(raw: string) {
    const link = document.createElement("a");
    link.download = "process-" + row.pid + ".json";
    link.href = URL.createObjectURL(new Blob([raw], { type: "application/json" }));
    link.click();
    window.setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  }
  return <>
    <h2>{row.name}</h2>
    <p>PID {row.pid} · Started {new Date(row.started).toLocaleString()}</p>
    <Button appearance="primary" disabled={busy} onClick={inspect}>{busy ? "Capturing…" : "Capture libraries"}</Button>
    {error && <p role="alert">{error}</p>}
    {result && <>
      <p>{result.executable || "Executable path unavailable"}</p>
      {result.disk ? <Product token={token} product={result.disk} /> :
        <p>Product version unavailable. Check the app’s About screen and publisher advisories.</p>}
      <p>{result.report.inventory.length} mapped libraries. Library versions and CVEs unchecked. Capture includes local file paths.</p>
      <div className="pc-bar"><Button disabled={!result.report.inventory.length}
        onClick={() => onOpen(result.report, row.name + " · PID " + row.pid)}>Open runtime SBOM</Button>
        <Button onClick={() => save(result.raw)}>Save capture</Button></div>
    </>}
    <h3>Established TCP peers</h3>
    {!network ? <p>TCP information unavailable.</p> : <>
      <div className="pc-peers">{row.peers.map((peer, i) => <div key={i}>
        <code>{peer.ip.includes(":") ? "[" + peer.ip + "]" : peer.ip}:{peer.port}</code> · {peer.public ? "Public" : "Non-public"}
        {peer.match && <b> · IP list match</b>}
        {peer.listed && <b> · DROP {peer.listed}</b>}
      </div>)}</div>
      {!row.peers.length && <p>None observed in this sample.</p>}
      {!!row.listeners.length && <p>Listening on all interfaces on TCP {row.listeners.join(", ")}. If intended for local use, review bind settings and firewall rules.</p>}
      <p>Connections reveal neither who initiated them nor what data moved. Verify unexpected peers with the publisher before taking action.</p>
    </>}
  </>;
}

type NvdPage = Awaited<ReturnType<typeof nvd>>;
type Lookup = {
  catalog?: NvdPage; cpe?: string; byCpe?: Record<string, NvdPage>; busy?: boolean; error?: string;
};

function Product({ token, product, registered }: {
  token: string; product: { name: string; version: string };
  registered?: { state: Lookup; update: (next: Lookup) => void };
}) {
  const [local, setLocal] = useState<Lookup>({});
  const state = registered ? registered.state : local;
  const update = registered ? registered.update : setLocal;
  const { catalog, cpe, byCpe, busy, error } = state;
  const results = cpe ? byCpe?.[cpe] : undefined;
  async function lookup() {
    update({ catalog, cpe, byCpe, busy: true });
    try {
      if (cpe) update({ catalog, cpe, byCpe: { ...byCpe, [cpe]: await nvd(token, { cpe }) } });
      else update({ catalog: await nvd(token, { name: product.name, version: product.version }) });
    } catch (e) { update({ catalog, cpe, byCpe, error: message(e) }); }
  }
  return <div>
    {registered ? <h3>Vulnerability check</h3> : <h3>{product.name} · {product.version}</h3>}
    <p>{registered ? "Check the registered version against the publisher’s release." : "Windows file metadata can differ from the running version."} Search sends this product name and version to NVD.</p>
    {!catalog && <Button disabled={busy} onClick={lookup}>Find product in NVD</Button>}
    {catalog && <>
      {catalog.partial && <p>Only the first 100 catalog entries were considered.</p>}
      {!catalog.items.length ? <p>No matching identifier found. Check the publisher’s advisories.</p> : <>
        <p>Confirm the vendor, product and version. Only check a catalog entry if it matches your app.</p>
        {catalog.items.map(id => <p key={id}><label><input type="radio" name={product.name + product.version} disabled={busy}
          checked={cpe === id} onChange={() => update({ catalog, cpe: id, byCpe })} />
          {id.split(":").slice(3, 6).join(" / ")}<br /><code>{id}</code></label></p>)}
        {(!registered || !results) && <Button disabled={!cpe || busy} onClick={lookup}>Check selected product with NVD</Button>}
      </>}
    </>}
    {busy && <p role="status">Contacting NVD…</p>}
    {error && <p role="alert">{error}</p>}
    {results && <>
      <p>{results.partial ? "First 100 CVEs" : results.items.length + " CVEs returned"} for the selected identifier.
        Confirm affected configurations with the publisher. Update affected software. Consider uninstalling unsupported apps you no longer need.</p>
      <div className="pc-peers">{results.items.map(id =>
        <a key={id} target="_blank" rel="noreferrer" href={"https://nvd.nist.gov/vuln/detail/" + encodeURIComponent(id)}>{id} </a>)}</div>
    </>}
  </div>;
}

function Files({ token }: { token: string }) {
  const [data, setData] = useState<Scan>();
  const [error, setError] = useState("");
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(0);
  const [checking, setChecking] = useState(false);
  const [matches, setMatches] = useState<Record<string, string[]>>({});
  const [pending, setPending] = useState(false);
  const running = data?.state === "Choosing" || data?.state === "Scanning";
  useEffect(() => {
    if (pending || (data && !running)) return;
    let done = false;
    const timer = window.setTimeout(() => {
      scan(token, "status").then(s => { if (!done) setData(s); })
        .catch(e => { if (!done) setError(message(e)); });
    }, data ? 1000 : 0);
    return () => { done = true; window.clearTimeout(timer); };
  }, [data, pending, running, token]);
  async function control(action: "start" | "cancel") {
    setPending(true); setError("");
    try {
      setData(await scan(token, action));
      if (action === "start") { setMatches({}); setSearch(""); setPage(0); }
    } catch (e) { setError(message(e)); }
    finally { setPending(false); }
  }
  const filtered = (data?.packages ?? []).filter(p => p.name.toLowerCase().includes(search.toLowerCase()));
  const visible = filtered.slice(page * 100, page * 100 + 100);
  const eligible = visible.filter(p => p.ecosystem !== "Windows");
  async function check() {
    setChecking(true); setError("");
    try {
      const result = await advisories(token, eligible.map(p => p.id));
      setMatches(previous => ({ ...previous, ...result }));
    } catch (e) { setError(message(e)); }
    finally { setChecking(false); }
  }
  return <div className="pc-panel">
    <h2>Software on disk</h2>
    <p>Choose a project, folder or drive root. Sentinel reads Python, npm, Maven JAR, .NET, Composer and local Windows EXE metadata. This does not establish runtime use or cover every desktop app.</p>
    <div className="pc-bar">
      <Button appearance="primary" icon={<FolderOpen20Regular />} disabled={running || pending || checking}
        onClick={() => control("start")}>Choose folder or drive</Button>
      {running && <Button disabled={pending || data?.state === "Choosing"} onClick={() => control("cancel")}>Stop scan</Button>}
      {data && <span role="status">{data.state} · {data.visited} folders · {data.count} distinct versions · {data.skipped} skipped</span>}
    </div>
    {error && <p role="alert">{error}</p>}
    {data && <p>{data.folder}</p>}
    {!!data?.packages.length && <>
      <hr />
      <h3>Check for known vulnerabilities</h3>
      <p>Checking sends this page’s non-Windows package names, ecosystems and versions to OSV. Filter out private packages first.
        A match needs review. Prefer a supported update. Consider removal only if the software is unneeded and you have checked dependencies.</p>
      <div className="pc-bar">
        <Input placeholder="Filter by package" aria-label="Filter by package" disabled={checking} value={search}
          onChange={(_, d) => { setSearch(d.value); setPage(0); }} />
        <Button disabled={checking || !eligible.length} onClick={check}>{checking ? "Checking…" : "Check " + eligible.length + " with OSV"}</Button>
        <span>{filtered.length} results · Page {page + 1}</span>
        <Button disabled={!page || checking} onClick={() => setPage(page - 1)}>Previous</Button>
        <Button disabled={(page + 1) * 100 >= filtered.length || checking} onClick={() => setPage(page + 1)}>Next</Button>
      </div>
      <table><thead><tr><th>Package</th><th>Version</th><th>Advisories</th><th>First location</th></tr></thead>
        <tbody>{visible.map(p => <tr key={p.id}><td>{p.name}<br />{p.ecosystem}</td><td>{p.version}</td>
          <td>{p.ecosystem === "Windows" ? <details><summary>Review with NVD</summary>
            <Product token={token} product={{ name: p.name, version: p.version }} /></details> : !matches[p.id] ? "Unchecked" : !matches[p.id].length ? "No match returned" : matches[p.id].map(id =>
            <a key={id} target="_blank" rel="noreferrer" href={"https://osv.dev/vulnerability/" + encodeURIComponent(id)}>{id} </a>)}</td>
          <td>{p.copies > 1 && <strong>{p.copies} copies · </strong>}{p.path}</td></tr>)}</tbody>
      </table>
    </>}
  </div>;
}

function Installed({ token }: { token: string }) {
  const [data, setData] = useState<Awaited<ReturnType<typeof installed>>>();
  const [error, setError] = useState("");
  const [revision, refresh] = useState(0);
  useEffect(() => {
    let done = false;
    installed(token).then(result => { if (!done) setData(result); })
      .catch(e => { if (!done) setError(message(e)); });
    return () => { done = true; };
  }, [token, revision]);
  return <div className="pc-panel">
    <div className="pc-bar">
      <h2>Installed applications</h2>
      <Button disabled={!data && !error} onClick={() => {
        setData(undefined); setError(""); refresh(n => n + 1);
      }}>Refresh inventory</Button>
    </div>
    <InstalledScan token={token} />
    {error && <p role="alert">{error}</p>}
    {!data && !error && <p role="status">Reading Windows registrations and matching running processes…</p>}
    {data?.warnings.map(w => <p role="alert" key={w}>{w}</p>)}
    {data && <RegistrationList token={token} apps={data.apps} />}
  </div>;
}

function RegistrationList({ token, apps }: { token: string; apps: Awaited<ReturnType<typeof installed>>["apps"] }) {
  const [search, setSearch] = useState("");
  const [selected, select] = useState<string>();
  const [raw, setRaw] = useState(false);
  const [components, showComponents] = useState(false);
  const [checks, setChecks] = useState<Record<string, Lookup>>({});
  const { visible, total, hidden } = registrationGroups(apps, raw, components, search);
  const current = visible.find(g => g.id === selected);
  const app = current?.records[0];
  return <>
    <div className="pc-bar">
      <Input aria-label="Find installed software" placeholder="App, publisher, version or source" value={search}
        onChange={(_, d) => { setSearch(d.value); select(undefined); }} />
      <label><input type="checkbox" checked={raw} onChange={e => {
        setRaw(e.target.checked); select(undefined);
      }} /> Raw registrations</label>
      <label><input type="checkbox" disabled={raw} checked={raw || components}
        onChange={e => showComponents(e.target.checked)} /> Show frameworks and resources</label>
    </div>
    <p role="status">{visible.length} of {total} {raw ? "registrations" : "product versions"}
      {!raw && <> · {apps.length} Windows registrations · {hidden} component records hidden</>}</p>
    <div className="pc-grid">
      <div className="pc-scroll">
        {!visible.length && <p>No matches. Try another search or include components.</p>}
        {visible.map(({ id, productId, records }) => {
          const row = records[0];
          const lookup = checks[productId];
          const results = lookup?.cpe ? lookup.byCpe?.[lookup.cpe] : undefined;
          return <button key={id} className="pc-registration" aria-pressed={selected === id}
            onClick={() => select(selected === id ? undefined : id)}>
            <strong>{row.name}</strong> · {row.version || "Version unknown"}
            {records.some(r => r.running.length) && <span className="pc-live">Running</span>}
            <small>{row.publisher || "Publisher unknown"}</small>
            <small>{raw ? row.kind + " · " + row.source + " · " + row.key
              : records.length + (records.length === 1 ? " registration" : " registrations")}
              {lookup?.busy ? " · Checking NVD…" : results && " · " + results.items.length
                + (results.partial ? "+" : "") + " CVEs returned"}</small>
          </button>;
        })}
      </div>
      <div className="pc-registration-detail">
        {!app || !current ? <p>Select an entry to expand its Windows registrations and check advisories.
          Running reflects the last refresh. A missing badge means no confirmed match. Portable apps may require a folder scan.</p> : <>
          <h3>{app.name} · {app.version || "Version unknown"}</h3>
          <p>{app.publisher || "Publisher unknown"}</p>
          {current.records.map(row => <div className="pc-record" key={JSON.stringify([row.source, row.key])}>
            <strong>{row.kind} · {row.source}</strong>
            <code>{row.key}</code>
            {row.running.map(p => <details key={p.pid + "/" + p.started}>
              <summary>{p.executable} · PID {p.pid}</summary>
              <p>Started {new Date(p.started).toLocaleString()} · {p.method}</p>
            </details>)}
          </div>)}
          {app.version ? <Product token={token} product={app} registered={{
            state: checks[current.productId] ?? {},
            update: next => setChecks(prev => ({ ...prev, [current.productId]: next })),
          }} /> : <p>Check the installed version in the app before looking for advisories.</p>}
        </>}
      </div>
    </div>
  </>;
}

function Requests() {
  const [summary, setSummary] = useState<ReturnType<typeof summarizeHar>>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [filter, setFilter] = useState(false);
  async function load(file: File) {
    setBusy(true); setError(""); setSummary(undefined); setFilter(false);
    try {
      if (file.size > 16 * 1024 * 1024) throw new Error();
      setSummary(summarizeHar(JSON.parse(await file.text())));
    } catch {
      setError("Use a valid HAR up to 16 MiB and 10,000 entries.");
    } finally { setBusy(false); }
  }
  const rows = (summary?.rows ?? []).filter(r => !filter || r.flags.length || r.origin.startsWith("http:"));
  return <div className="pc-panel">
    <h2>Review outbound HTTP requests</h2>
    <p>Export a sanitized HAR from your app’s network tools. This tab reads it locally. No request values are displayed.
      A log can include cached or failed requests and cannot establish PID, delivery or intent.</p>
    <div className="pc-bar">
      <input type="file" aria-label="Request log" accept=".har,.json" disabled={busy} onChange={e => {
        const file = e.target.files?.[0]; if (file) load(file); e.target.value = "";
      }} />
      {summary && <Button onClick={() => setSummary(undefined)}>Clear request summary</Button>}
    </div>
    {error && <p role="alert">{error}</p>}
    {summary && <>
      <p role="status">{rows.length} of {summary.rows.length} HTTP requests · {summary.skipped} entries skipped.
        Categories come from field names and can be wrong. Check cleartext HTTP and unexpected destinations first.</p>
      <label><input type="checkbox" checked={filter} onChange={e => setFilter(e.target.checked)} /> Only HTTP or flagged fields</label>
      <table><thead><tr><th>Destination</th><th>Request</th><th>Reported body</th><th>Review</th></tr></thead>
        <tbody>{rows.map((row, i) => <tr key={i}>
          <td>{row.origin}</td><td>{row.method}<br />{row.received ? "Status recorded" : "No status"}</td>
          <td>{row.body}<br />{row.size === null ? "Size unknown" : row.size + " bytes"}</td>
          <td>{row.origin.startsWith("http:") && <b>Cleartext HTTP · </b>}{row.flags.join(", ") || "No field indicators"}</td>
        </tr>)}</tbody>
      </table>
    </>}
  </div>;
}
