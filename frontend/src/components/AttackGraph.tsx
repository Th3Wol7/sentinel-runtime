import { useEffect, useMemo, useRef, useState } from "react";
import { Input, Button, makeStyles, tokens } from "@fluentui/react-components";
import { Search16Regular, ArrowDownload16Regular, ArrowClockwise16Regular } from "@fluentui/react-icons";
import { Finding, urgency } from "../data";

const useToolStyles = makeStyles({
  tools: { display: "flex", gap: tokens.spacingHorizontalS, alignItems: "center", justifyContent: "flex-end", marginBottom: tokens.spacingVerticalS, flexWrap: "wrap" },
  search: { marginRight: "auto", maxWidth: "220px" },
});

type Kind = "app" | "pkg" | "cve" | "fn";
type GNode = {
  id: string;
  kind: Kind;
  title: string;
  sub: string;
  full: string;
  x: number;
  y: number;
  reach?: boolean;
};
type GEdge = { observed: boolean; confidence: number; evidence_source: string; from: string; to: string; type: "dep" | "vuln" | "infn" | "reaches" };

const NODE_W = 152;
const NODE_H = 44;
const GAP = 16;
const LABEL_Y = 12;
const TOP = 30;
const COLS: Record<Kind, number> = { app: 6, pkg: 178, cve: 350, fn: 522 };

function lastSeg(s: string): string {
  const p = s.split(".");
  const tail = p[p.length - 1] || s;
  return tail.replace(/_/g, " "); // humanize routine names - no code identifiers in the UI
}
function firstSeg(s: string): string {
  return s.split(".")[0] || s;
}

function layout(findings: Finding[], collapsed: Set<string>) {
  const nodes = new Map<string, GNode>();
  const edges: GEdge[] = [];
  const add = (n: GNode) => {
    if (!nodes.has(n.id)) nodes.set(n.id, n);
    return n.id;
  };

  const app: GNode = { id: "app", kind: "app", title: "Application", sub: "monitored service", full: "Monitored application", x: COLS.app, y: 0 };
  add(app);

  for (const f of findings) {
    const inferred = { observed: false, confidence: 50, evidence_source: f.finding_id ?? "Imported finding" };
    const pkgId = `pkg:${f.distribution}@${f.version}`;
    const pkg = add({
      id: pkgId,
      kind: "pkg",
      title: f.distribution,
      sub: f.version,
      full: `${f.distribution} ${f.version}`,
      x: COLS.pkg,
      y: 0,
    });
    edges.push({ ...inferred, from: app.id, to: pkg, type: "dep" });
    if (collapsed.has(pkgId)) continue; // hidden: downstream vulns + affected code
    const cve = add({
      id: `cve:${f.cve}`,
      kind: "cve",
      title: f.cve,
      sub: `${urgency(f.risk)} severity`,
      full: `${f.cve} - ${urgency(f.risk)} severity`,
      x: COLS.cve,
      y: 0,
    });
    edges.push({ ...inferred, from: pkg, to: cve, type: "vuln" });
    for (const fn of f.functions) {
      const last = f.evidence?.[f.evidence.length - 1];
      const matched = f.reachable === true && (last === fn || last === "observed executing " + fn);
      const fid = add({
        id: `fn:${fn}`,
        kind: "fn",
        title: lastSeg(fn),
        sub: `in ${firstSeg(fn)}`,
        full: `Affected code “${lastSeg(fn)}” in ${firstSeg(fn)}`,
        x: COLS.fn,
        y: 0,
        reach: matched,
      });
      edges.push({ ...inferred, from: cve, to: fid, type: "infn" });
      if (matched) edges.push({ ...inferred, observed: f.executed === true, confidence: f.executed ? 90 : 50, from: app.id, to: fid, type: "reaches" });
    }
  }

  // Vertically centre each column's stack within the tallest column.
  const byCol: Record<Kind, GNode[]> = { app: [], pkg: [], cve: [], fn: [] };
  for (const n of nodes.values()) byCol[n.kind].push(n);
  const maxCount = Math.max(...Object.values(byCol).map((c) => c.length));
  const totalH = TOP + maxCount * (NODE_H + GAP) - GAP + 10;
  for (const col of Object.values(byCol)) {
    const blockH = col.length * (NODE_H + GAP) - GAP;
    const start = TOP + (totalH - TOP - 10 - blockH) / 2;
    col.forEach((n, i) => (n.y = start + i * (NODE_H + GAP)));
  }
  return { nodes, edges, width: COLS.fn + NODE_W + 6, height: totalH };
}

function edgePath(a: GNode, b: GNode): string {
  const x1 = a.x + NODE_W;
  const y1 = a.y + NODE_H / 2;
  const x2 = b.x;
  const y2 = b.y + NODE_H / 2;
  const dx = (x2 - x1) * 0.5; // smooth S-curve control handles
  return `M${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;
}

export function download(name: string, text: string, mime: string) {
  const url = URL.createObjectURL(new Blob([text], { type: mime }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

export function AttackGraph({ findings, active }: { findings: Finding[]; active: string | null }) {
  const tool = useToolStyles();
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());
  const [query, setQuery] = useState("");
  const { nodes, edges, width, height } = useMemo(() => layout(findings, collapsed), [findings, collapsed]);
  const toggle = (id: string) =>
    setCollapsed((prev) => {
      const next = new Set(prev);
      next.has(id) ? next.delete(id) : next.add(id);
      return next;
    });

  // Which nodes/edges belong to the focused CVE's path.
  const onNodes = useMemo(() => {
    const s = new Set<string>();
    if (!active) return s;
    const f = findings.find((x) => x.cve === active);
    if (!f) return s;
    s.add("app");
    s.add(`pkg:${f.distribution}`);
    s.add(`cve:${f.cve}`);
    for (const fn of f.functions) s.add(`fn:${fn}`);
    return s;
  }, [active, findings]);

  // Graph search: nodes whose title/detail matches the query (empty = no filter).
  const matched = useMemo(() => {
    const q = query.trim().toLowerCase();
    const s = new Set<string>();
    if (!q) return s;
    for (const n of nodes.values()) if (`${n.title} ${n.sub} ${n.full}`.toLowerCase().includes(q)) s.add(n.id);
    return s;
  }, [query, nodes]);

  function exportGraph(kind: "json" | "svg") {
    if (kind === "json") {
      const data = {
        nodes: [...nodes.values()].map(({ id, kind, title, sub, reach }) => ({ id, kind, title, sub, reach })),
        edges,
      };
      download("attack-graph.json", JSON.stringify(data, null, 2), "application/json");
    } else if (svgRef.current) {
      download("attack-graph.svg", svgRef.current.outerHTML, "image/svg+xml");
    }
  }

  // Pan + zoom.
  const svgRef = useRef<SVGSVGElement>(null);
  const [t, setT] = useState({ s: 1, x: 0, y: 0 });
  const drag = useRef<{ x: number; y: number; tx: number; ty: number } | null>(null);

  useEffect(() => {
    const svg = svgRef.current;
    if (!svg) return;
    function onWheel(e: WheelEvent) {
      e.preventDefault();
      const factor = e.deltaY < 0 ? 1.12 : 1 / 1.12;
      setT((p) => {
        const s = Math.min(5, Math.max(0.4, p.s * factor));
        const cx = width / 2;
        const cy = height / 2;
        return { s, x: cx - (cx - p.x) * (s / p.s), y: cy - (cy - p.y) * (s / p.s) };
      });
    }
    svg.addEventListener("wheel", onWheel, { passive: false });
    return () => svg.removeEventListener("wheel", onWheel);
  }, [width, height]);

  function onDown(e: React.MouseEvent) {
    drag.current = { x: e.clientX, y: e.clientY, tx: t.x, ty: t.y };
  }
  function onMove(e: React.MouseEvent) {
    if (!drag.current || !svgRef.current) return;
    const k = width / svgRef.current.getBoundingClientRect().width;
    setT((p) => ({ ...p, x: drag.current!.tx + (e.clientX - drag.current!.x) * k, y: drag.current!.ty + (e.clientY - drag.current!.y) * k }));
  }
  const endDrag = () => (drag.current = null);

  if (findings.length === 0) {
    return <p className="empty">No findings to graph.</p>;
  }

  const labels: [Kind, string][] = [
    ["app", "Application"],
    ["pkg", "Component"],
    ["cve", "Vulnerability"],
    ["fn", "Affected code"],
  ];

  return (
    <div className="graph-wrap">
      <div className={tool.tools}>
        <Input
          className={tool.search}
          contentBefore={<Search16Regular />}
          type="search"
          placeholder="Search graph…"
          value={query}
          onChange={(_, d) => setQuery(d.value)}
          aria-label="Search graph nodes"
        />
        <Button size="small" icon={<ArrowDownload16Regular />} onClick={() => exportGraph("json")} title="Download graph data as JSON">Export JSON</Button>
        <Button size="small" icon={<ArrowDownload16Regular />} onClick={() => exportGraph("svg")} title="Download graph as SVG">Export SVG</Button>
        {(t.s !== 1 || t.x !== 0 || t.y !== 0) && (
          <Button size="small" icon={<ArrowClockwise16Regular />} onClick={() => setT({ s: 1, x: 0, y: 0 })}>Reset view</Button>
        )}
      </div>
      <div className="graph-legend">
        <span className="legend-item"><span className="legend-swatch app" />Application</span>
        <span className="legend-item"><span className="legend-swatch" />Component / vulnerability</span>
        <span className="legend-item"><span className="legend-swatch reach" />Matched path · dashed edges inferred</span>
        <span className="legend-item"><span className="legend-line" />Reachable path</span>
        <span className="legend-item legend-hint">Click a component to collapse its branch · scroll to zoom · drag to pan</span>
      </div>
      <svg
        ref={svgRef}
        className={`graph${active ? " focusing" : ""}${drag.current ? " grabbing" : ""}`}
        viewBox={`0 0 ${width} ${height}`}
        role="img"
        aria-label="Attack graph: application to vulnerable functions"
        onMouseDown={onDown}
        onMouseMove={onMove}
        onMouseUp={endDrag}
        onMouseLeave={endDrag}
      >
        {labels.map(([k, lbl]) => (
          <text key={k} className="col-label" x={COLS[k]} y={LABEL_Y}>
            {lbl}
          </text>
        ))}

        <g transform={`translate(${t.x} ${t.y}) scale(${t.s})`}>
          <g>
            {edges.map((e, i) => {
            const a = nodes.get(e.from)!;
            const b = nodes.get(e.to)!;
            const on = onNodes.has(e.from) && onNodes.has(e.to);
            return (
              <path
                key={i}
                className={`edge${e.type === "reaches" ? " reaches" : ""}${on ? " on" : ""}`}
                d={edgePath(a, b)}
                strokeDasharray={e.observed ? undefined : "5 3"}
              ><title>{e.observed ? "Observed" : "Inferred"} · {e.confidence}/100 · {e.evidence_source}</title></path>
            );
          })}
        </g>

        {[...nodes.values()].map((n) => {
          const on = onNodes.has(n.id);
          const dim = matched.size > 0 && !matched.has(n.id);
          const hit = matched.has(n.id);
          const cls =
            n.kind === "app" ? "node-box app" : n.reach ? "node-box reach" : "node-box";
          const isPkg = n.kind === "pkg";
          const shut = collapsed.has(n.id);
          return (
            <g
              key={n.id}
              className={`node${on ? " on" : ""}${isPkg ? " toggleable" : ""}${dim ? " dim" : ""}${hit ? " hit" : ""}`}
              onClick={isPkg ? () => toggle(n.id) : undefined}
            >
              <title>{isPkg ? `${n.full} - ${shut ? "show" : "hide"} vulnerabilities` : n.full}</title>
              <rect className={cls} x={n.x} y={n.y} width={NODE_W} height={NODE_H} rx={10} />
              <text className="node-t" x={n.x + 13} y={n.y + 19}>
                {n.title}
              </text>
              <text className="node-s" x={n.x + 13} y={n.y + 34}>
                {n.sub}
              </text>
              {isPkg && (
                <text className="node-toggle" x={n.x + NODE_W - 16} y={n.y + 27}>
                  {shut ? "+" : "-"}
                </text>
              )}
            </g>
            );
          })}
        </g>
      </svg>
    </div>
  );
}
