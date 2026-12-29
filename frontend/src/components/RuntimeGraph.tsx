import { useState } from "react";
import { Badge, Button, Card, Caption1, Input, Select, Subtitle2, Text, tokens } from "@fluentui/react-components";
import { evidenceRecord } from "../api";
import type { Analysis, RuntimeNode } from "../data";
import { AttackGraph, download } from "./AttackGraph";

const pageSize = 12;
const caption = (n: RuntimeNode) => [n.label, n.name, n.version].filter(Boolean).join(" ");
const bar = { display: "flex", alignItems: "center", flexWrap: "wrap", gap: 8 } as const;

export default function RuntimeGraph({ report, active, focus, onFinding }: {
  report: Analysis; active: string | null; focus?: string; onFinding: (id: string) => void;
}) {
  const [paths, setPaths] = useState(false);
  const [query, setQuery] = useState("");
  const [kind, setKind] = useState("");
  const [node, setNode] = useState("");
  const [finding, setFinding] = useState(focus);
  const [page, setPage] = useState(0);
  const [index, setIndex] = useState(0);
  const legacy = <AttackGraph findings={report.findings}
    active={report.findings.find(f => f.finding_id === active)?.cve ?? active} />;
  if (report.metadata?.engine_version !== "2.4" || !report.graph) return legacy;
  const { nodes, edges } = report.graph;
  const names = new Map(nodes.map(n => [n.id, caption(n)]));
  const term = query.trim().toLowerCase();
  const matches = edges.filter(e =>
    (!finding || e.finding_id === finding) &&
    (!node || e.source === node || e.target === node) &&
    (!kind || e.observed === (kind === "observed")) &&
    (!term || [names.get(e.source), e.type, names.get(e.target)].join(" ").toLowerCase().includes(term)));
  const start = page * pageSize;
  const selected = matches[start + index];
  const linked = selected?.finding_id && report.findings.find(f => f.finding_id === selected.finding_id);
  function reset(id = "") {
    setQuery(""); setKind(""); setNode(id); setFinding(undefined); setPage(0); setIndex(0);
  }
  return <>
    <div style={{ ...bar, marginBottom: 12 }}>
      <Subtitle2>Runtime security graph</Subtitle2>
      <Caption1>{nodes.length} nodes · {edges.length} relationships · {report.inventory.length} components</Caption1>
      <Button onClick={() => setPaths(!paths)}>{paths ? "Runtime relationships" : "Finding paths"}</Button>
      <Button onClick={() => download("runtime-graph.json", JSON.stringify(report.graph, null, 2), "application/json")}>Export graph</Button>
    </div>
    {paths ? legacy : <div style={{ display: "grid", gap: 16, gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 460px), 1fr))", alignItems: "start" }}>
      <Card>
        <div style={bar}>
          <Input aria-label="Search relationships" placeholder="Search nodes or relationships" value={query}
            onChange={(_, d) => { setQuery(d.value); setPage(0); setIndex(0); }} />
          <Select aria-label="Evidence type" value={kind} onChange={e => { setKind(e.target.value); setPage(0); setIndex(0); }}>
            <option value="">All evidence</option><option value="observed">Observed</option><option value="inferred">Inferred</option>
          </Select>
          <Button onClick={() => reset()}>Reset</Button>
        </div>
        <Text>{finding ? "Selected finding" : names.get(node) ?? "All nodes"} · {matches.length} relationships</Text>
        {matches.slice(start, start + pageSize).map((e, i) =>
          <div key={i} style={{ display: "grid", gridTemplateColumns: "1fr auto 1fr", gap: 4,
            background: i === index ? tokens.colorNeutralBackground3 : undefined }}>
            <Button size="small" appearance="subtle" style={{ overflowWrap: "anywhere" }} onClick={() => reset(e.source)}>{names.get(e.source)}</Button>
            <Button size="small" appearance={i === index ? "primary" : "outline"} onClick={() => setIndex(i)}>
              <span>{e.type} →<br />{e.observed ? "Observed" : "Inferred"} · {e.confidence}/100</span>
            </Button>
            <Button size="small" appearance="subtle" style={{ overflowWrap: "anywhere" }} onClick={() => reset(e.target)}>{names.get(e.target)}</Button>
          </div>)}
        <div style={bar}>
          <Button disabled={!page} onClick={() => { setPage(page - 1); setIndex(0); }}>Previous</Button>
          <Button disabled={start + pageSize >= matches.length} onClick={() => { setPage(page + 1); setIndex(0); }}>Next</Button>
          <Caption1>Choose a node to follow its links or a relationship to inspect evidence.</Caption1>
        </div>
      </Card>
      {selected && <Card style={{ overflowWrap: "anywhere", minWidth: 0 }}>
        <Subtitle2>{names.get(selected.source)} → {names.get(selected.target)}</Subtitle2>
        <div style={bar}>
          <Badge color={selected.observed ? "success" : "warning"}>{selected.observed ? "Observed" : "Inferred"}</Badge>
          {selected.type} · Confidence {selected.confidence}/100
        </div>
        {linked && <Button onClick={() => onFinding(selected.finding_id!)}>View {linked.cve} score · {linked.risk ?? "Unknown"}</Button>}
        <Caption1>Capture SHA-256 · {report.metadata.timestamp ?? "Time unknown"}</Caption1>
        <code>{selected.artifact}</code>
        <Text weight="semibold">Report evidence</Text>
        <code>{selected.evidence_source}</code>
        <pre style={{ whiteSpace: "pre-wrap", maxHeight: "45vh", overflow: "auto", margin: 0 }}>
          {JSON.stringify(evidenceRecord(report, selected.evidence_source), null, 2)}
        </pre>
      </Card>}
    </div>}
  </>;
}
