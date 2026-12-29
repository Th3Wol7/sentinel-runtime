import { useEffect, useMemo, useRef, useState } from "react";
import { makeStyles, tokens, Button, Caption1 } from "@fluentui/react-components";
import { ArrowClockwise16Regular } from "@fluentui/react-icons";
import { Finding, HostContext, urgency } from "../data";

type Kind = "internet" | "node" | "pod" | "container" | "app" | "comp";
type GNode = { id: string; kind: Kind; title: string; sub: string; x: number; y: number; exposed?: boolean; risk?: number; cve?: string };
type GEdge = { from: string; to: string; exposed?: boolean };

const COL: Record<Kind, number> = { internet: 8, node: 180, pod: 352, container: 524, app: 696, comp: 868 };
const NODE_W = 150, NODE_H = 46, GAP = 16, TOP = 28;
const LABELS: [Kind, string][] = [["internet", "Exposure"], ["node", "Node"], ["pod", "Pod"], ["container", "Container"], ["app", "Workload"], ["comp", "Components"]];

function build(findings: Finding[]) {
  const groups = new Map<string, { ctx: HostContext; comps: Map<string, Finding> }>();
  for (const f of findings) {
    const ctx = f.context || {};
    const key = ctx.container || ctx.host || "workload";
    const g = groups.get(key) || { ctx, comps: new Map<string, Finding>() };
    const prev = g.comps.get(f.distribution);
    if (!prev || (f.risk ?? -1) > (prev.risk ?? -1)) g.comps.set(f.distribution, f);
    groups.set(key, g);
  }

  const nodes = new Map<string, GNode>();
  const edges: GEdge[] = [];
  const add = (n: Omit<GNode, "x" | "y">) => { if (!nodes.has(n.id)) nodes.set(n.id, { ...n, x: COL[n.kind], y: 0 }); };
  const link = (from: string, to: string, exposed?: boolean) => { if (!edges.some((e) => e.from === from && e.to === to)) edges.push({ from, to, exposed }); };

  for (const [key, g] of groups) {
    const c = g.ctx;
    const chain: Omit<GNode, "x" | "y">[] = [];
    if (c.internet_exposed) chain.push({ id: "internet", kind: "internet", title: "Internet", sub: "public", exposed: true });
    if (c.host) chain.push({ id: `node:${c.host}`, kind: "node", title: c.host, sub: "host / node" });
    if (c.pod) chain.push({ id: `pod:${c.pod}`, kind: "pod", title: c.pod, sub: "kubernetes pod" });
    if (c.container) chain.push({ id: `container:${c.container}`, kind: "container", title: c.container, sub: c.privileged ? "privileged" : "container" });
    chain.push({ id: `app:${key}`, kind: "app", title: "Workload", sub: c.root ? "runs as root" : "service" });
    chain.forEach((n, i) => { add(n); if (i > 0) link(chain[i - 1].id, n.id, c.internet_exposed); });
    for (const [dist, f] of g.comps) {
      const id = `comp:${key}:${dist}`;
      add({ id, kind: "comp", title: dist, sub: f.cve, risk: f.risk ?? undefined, cve: f.cve });
      link(`app:${key}`, id);
    }
  }

  // Stack each column vertically, centred.
  const byCol: Record<Kind, GNode[]> = { internet: [], node: [], pod: [], container: [], app: [], comp: [] };
  for (const n of nodes.values()) byCol[n.kind].push(n);
  const maxCount = Math.max(1, ...Object.values(byCol).map((c) => c.length));
  const height = TOP + maxCount * (NODE_H + GAP) - GAP + 12;
  for (const col of Object.values(byCol)) {
    const start = TOP + (height - TOP - 12 - (col.length * (NODE_H + GAP) - GAP)) / 2;
    col.forEach((n, i) => (n.y = start + i * (NODE_H + GAP)));
  }
  return { nodes, edges, width: COL.comp + NODE_W + 8, height };
}

const useStyles = makeStyles({
  wrap: { position: "relative", width: "100%", overflow: "hidden" },
  reset: { position: "absolute", top: "6px", right: "6px", zIndex: 1 },
  svg: { width: "100%", display: "block", cursor: "grab", userSelect: "none", "&.grab": { cursor: "grabbing" } },
  colLabel: { fontSize: "11px", fontWeight: tokens.fontWeightSemibold, fill: tokens.colorNeutralForeground3 },
  edge: { fill: "none", stroke: tokens.colorNeutralStroke1, strokeWidth: 1.4 },
  edgeExposed: { stroke: tokens.colorPaletteRedBorderActive, strokeWidth: 2.2 },
  box: { fill: tokens.colorNeutralBackground1, stroke: tokens.colorNeutralStroke1, strokeWidth: 1 },
  boxSel: { stroke: tokens.colorBrandStroke1, strokeWidth: 2 },
  boxExposed: { stroke: tokens.colorPaletteRedBorderActive },
  title: { fill: tokens.colorNeutralForeground1, fontSize: "12.5px", fontWeight: tokens.fontWeightSemibold },
  sub: { fill: tokens.colorNeutralForeground3, fontSize: "11px" },
  detail: { marginTop: tokens.spacingVerticalM, color: tokens.colorNeutralForeground2 },
});

export function ContainerGraph({ findings, onOpenCve }: { findings: Finding[]; onOpenCve: (cve: string) => void }) {
  const styles = useStyles();
  const { nodes, edges, width, height } = useMemo(() => build(findings), [findings]);
  const [sel, setSel] = useState<string | null>(null);
  const [t, setT] = useState({ s: 1, x: 0, y: 0 });
  const svgRef = useRef<SVGSVGElement>(null);
  const drag = useRef<{ x: number; y: number; tx: number; ty: number } | null>(null);

  useEffect(() => {
    const svg = svgRef.current; if (!svg) return;
    function onWheel(e: WheelEvent) {
      e.preventDefault();
      const f = e.deltaY < 0 ? 1.12 : 1 / 1.12;
      setT((p) => { const s = Math.min(4, Math.max(0.4, p.s * f)); const cx = width / 2, cy = height / 2; return { s, x: cx - (cx - p.x) * (s / p.s), y: cy - (cy - p.y) * (s / p.s) }; });
    }
    svg.addEventListener("wheel", onWheel, { passive: false });
    return () => svg.removeEventListener("wheel", onWheel);
  }, [width, height]);

  if (nodes.size === 0) return <Caption1>No host or container context in this report.</Caption1>;
  const edgePath = (a: GNode, b: GNode) => { const x1 = a.x + NODE_W, y1 = a.y + NODE_H / 2, x2 = b.x, y2 = b.y + NODE_H / 2, dx = (x2 - x1) * 0.5; return `M${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`; };
  const selected = sel ? nodes.get(sel) : null;

  return (
    <div className={styles.wrap}>
      {(t.s !== 1 || t.x !== 0 || t.y !== 0) && <Button className={styles.reset} size="small" icon={<ArrowClockwise16Regular />} onClick={() => setT({ s: 1, x: 0, y: 0 })}>Reset view</Button>}
      <svg ref={svgRef} className={`${styles.svg} ${drag.current ? "grab" : ""}`} viewBox={`0 0 ${width} ${height}`} role="img" aria-label="Container topology"
        onMouseDown={(e) => (drag.current = { x: e.clientX, y: e.clientY, tx: t.x, ty: t.y })}
        onMouseMove={(e) => { if (!drag.current || !svgRef.current) return; const k = width / svgRef.current.getBoundingClientRect().width; setT((p) => ({ ...p, x: drag.current!.tx + (e.clientX - drag.current!.x) * k, y: drag.current!.ty + (e.clientY - drag.current!.y) * k })); }}
        onMouseUp={() => (drag.current = null)} onMouseLeave={() => (drag.current = null)}>
        {LABELS.map(([k, l]) => <text key={k} className={styles.colLabel} x={COL[k]} y={14}>{l}</text>)}
        <g transform={`translate(${t.x} ${t.y}) scale(${t.s})`}>
          {edges.map((e, i) => { const a = nodes.get(e.from)!, b = nodes.get(e.to)!; return <path key={i} className={`${styles.edge} ${e.exposed ? styles.edgeExposed : ""}`} d={edgePath(a, b)} />; })}
          {[...nodes.values()].map((n) => (
            <g key={n.id} style={{ cursor: "pointer" }} onClick={() => { setSel(n.id); if (n.cve) onOpenCve(n.cve); }}>
              <title>{n.title} - {n.sub}</title>
              <rect className={`${styles.box} ${sel === n.id ? styles.boxSel : ""} ${n.exposed ? styles.boxExposed : ""}`} x={n.x} y={n.y} width={NODE_W} height={NODE_H} rx={8}
                    fill={n.kind === "comp" && n.risk != null ? (n.risk >= 90 ? tokens.colorPaletteRedBackground2 : n.risk >= 70 ? tokens.colorPaletteDarkOrangeBackground2 : undefined) : undefined} />
              <text className={styles.title} x={n.x + 12} y={n.y + 19}>{n.title.length > 18 ? n.title.slice(0, 17) + "…" : n.title}</text>
              <text className={styles.sub} x={n.x + 12} y={n.y + 34}>{n.kind === "comp" && n.risk != null ? `${urgency(n.risk)} · ${n.sub}` : n.sub}</text>
            </g>
          ))}
        </g>
      </svg>
      {selected && <Caption1 className={styles.detail}>{selected.title} - {selected.sub}{selected.cve ? " (opened in Vulnerabilities)" : ""}. Scroll to zoom, drag to pan.</Caption1>}
    </div>
  );
}
