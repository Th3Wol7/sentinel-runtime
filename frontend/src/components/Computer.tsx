import { useEffect, useState } from "react";
import { Button, Input, Select } from "@fluentui/react-components";
import { ArrowSync20Regular, FolderOpen20Regular, Search20Regular } from "@fluentui/react-icons";
import { Analysis } from "../data";
import { advisories, capture, nvd, scan, Scan, snapshot, Snapshot, Task } from "../local";
import "../styles/computer.css";

type Props = { token: string; onOpen: (report: Analysis, name: string) => void };
const message = (e: unknown) => e instanceof Error ? e.message : "Local service unavailable";
const identity = (row: Task) => [row.pid, row.started, row.name].join("/");
const matched = (row: Task) => row.peers.some(peer => peer.match);
const external = (row: Task) => row.peers.some(peer => peer.public);

export default function Computer(props: Props) {
  const [files, setFiles] = useState(false);
  return <section className="computer">
    <div className="pc-bar">
      <h1>Inspect this computer</h1>
      <div className="pc-switch">
        <button aria-pressed={!files} onClick={() => setFiles(false)}>Running apps</button>
        <button aria-pressed={files} onClick={() => setFiles(true)}>Folder or drive</button>
      </div>
    </div>
    {files ? <Files token={props.token} /> : <Running {...props} />}
  </section>;
}

function Running({ token, onOpen }: Props) {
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
        const result = await snapshot(token, watch);
        if (!done) { setData(result); setError(""); }
      } catch (e) {
        if (!done) { setError(message(e)); setData(undefined); setLive(false); }
      }
      if (!done && live) timer = window.setTimeout(update, 5000);
    }
    update();
    return () => { done = true; window.clearTimeout(timer); };
  }, [token, watch, live, revision]);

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
    <div className="pc-stats">
      <div><strong>{data ? rows.length : "?"}</strong>Visible processes</div>
      <div><strong>{data?.network ? rows.filter(external).length : "?"}</strong>With public TCP peers</div>
      <div><strong>{data?.network ? rows.filter(r => r.listeners.length).length : "?"}</strong>Listening on all interfaces</div>
      <div><strong>{watch && data?.network ? rows.filter(matched).length : "—"}</strong>With IP list matches</div>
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
      </div>)}</div>
      {!row.peers.length && <p>None observed in this sample.</p>}
      {!!row.listeners.length && <p>Listening on all interfaces on TCP {row.listeners.join(", ")}. If intended for local use, review bind settings and firewall rules.</p>}
      <p>Connections reveal neither who initiated them nor what data moved. Verify unexpected peers with the publisher before taking action.</p>
    </>}
  </>;
}

function Product({ token, product }: { token: string; product: { name: string; version: string } }) {
  const [catalog, setCatalog] = useState<Awaited<ReturnType<typeof nvd>>>();
  const [cpe, setCpe] = useState("");
  const [results, setResults] = useState<Awaited<ReturnType<typeof nvd>>>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function lookup() {
    setBusy(true); setError(""); setResults(undefined);
    try {
      if (cpe) setResults(await nvd(token, { cpe }));
      else setCatalog(await nvd(token, product));
    } catch (e) { setError(message(e)); }
    finally { setBusy(false); }
  }
  return <div>
    <h3>{product.name} · {product.version}</h3>
    <p>Windows file metadata can differ from the running version. Search sends this product name and version to NVD.</p>
    {!catalog && <Button disabled={busy} onClick={lookup}>Find product in NVD</Button>}
    {catalog && <>
      {catalog.partial && <p>Only the first 100 catalog entries were considered.</p>}
      {!catalog.items.length ? <p>No matching identifier found. Check the publisher’s advisories.</p> : <>
        <p>Confirm the vendor, product and version. Only check a catalog entry if it matches your app.</p>
        {catalog.items.map(id => <p key={id}><label><input type="radio" name="product" disabled={busy}
          checked={cpe === id} onChange={() => { setCpe(id); setResults(undefined); }} />
          {id.split(":").slice(3, 6).join(" / ")}<br /><code>{id}</code></label></p>)}
        <Button disabled={!cpe || busy} onClick={lookup}>Check selected product with NVD</Button>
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
  async function check() {
    setChecking(true); setError("");
    try {
      const result = await advisories(token, visible.map(p => p.id));
      setMatches(previous => ({ ...previous, ...result }));
    } catch (e) { setError(message(e)); }
    finally { setChecking(false); }
  }
  return <div className="pc-panel">
    <h2>Installed packages</h2>
    <p>Choose a project, folder or drive root. Sentinel reads Python and npm installation metadata. This does not establish runtime use or cover every desktop app.</p>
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
      <p>Checking sends only this page’s package names, ecosystems and versions to OSV. Filter out private packages first.
        A match needs review. Prefer a supported update. Consider removal only if the software is unneeded and you have checked dependencies.</p>
      <div className="pc-bar">
        <Input placeholder="Filter by package" aria-label="Filter by package" disabled={checking} value={search}
          onChange={(_, d) => { setSearch(d.value); setPage(0); }} />
        <Button disabled={checking || !visible.length} onClick={check}>{checking ? "Checking…" : "Check " + visible.length + " with OSV"}</Button>
        <span>{filtered.length} results · Page {page + 1}</span>
        <Button disabled={!page || checking} onClick={() => setPage(page - 1)}>Previous</Button>
        <Button disabled={(page + 1) * 100 >= filtered.length || checking} onClick={() => setPage(page + 1)}>Next</Button>
      </div>
      <table><thead><tr><th>Package</th><th>Version</th><th>Advisories</th><th>First location</th></tr></thead>
        <tbody>{visible.map(p => <tr key={p.id}><td>{p.name}<br />{p.ecosystem}</td><td>{p.version}</td>
          <td>{!matches[p.id] ? "Unchecked" : !matches[p.id].length ? "No match returned" : matches[p.id].map(id =>
            <a key={id} target="_blank" rel="noreferrer" href={"https://osv.dev/vulnerability/" + encodeURIComponent(id)}>{id} </a>)}</td>
          <td>{p.copies > 1 && <strong>{p.copies} copies · </strong>}{p.path}</td></tr>)}</tbody>
      </table>
    </>}
  </div>;
}
