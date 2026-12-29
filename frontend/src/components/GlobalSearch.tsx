import { useMemo, useState } from "react";
import { Combobox, Option, OptionGroup } from "@fluentui/react-components";
import { Search20Regular } from "@fluentui/react-icons";
import { Component, Finding } from "../data";

// A cross-entity launcher: one query over the inventory and findings, surfacing
// vulnerabilities, components, affected code, and hosts/containers. Selecting a
// result navigates to the right screen (a CVE opens in Vulnerabilities, etc.).
type Hit = { kind: "vuln" | "component" | "code" | "host"; cve?: string; nav?: string; label: string; sub: string };
const GROUP_LABEL: Record<Hit["kind"], string> = {
  vuln: "Vulnerabilities", component: "Components", code: "Affected code", host: "Hosts & containers",
};

function searchHits(inventory: Component[], findings: Finding[], q: string): Hit[] {
  const s = q.trim().toLowerCase();
  if (!s) return [];
  const hits: Hit[] = [];
  for (const item of inventory) {
    if (item.name.toLowerCase().includes(s) || item.version?.toLowerCase().includes(s))
      hits.push({ kind: "component", nav: "sbom", label: item.name, sub: item.version ?? item.kind });
  }
  const hosts = new Set<string>();
  for (const f of findings) {
    if (f.cve.toLowerCase().includes(s) || f.distribution.toLowerCase().includes(s) || f.version.toLowerCase().includes(s))
      hits.push({ kind: "vuln", cve: f.cve, label: f.cve, sub: `${f.distribution} ${f.version}` });
    for (const fn of f.functions) if (fn.toLowerCase().includes(s)) hits.push({ kind: "code", cve: f.cve, label: fn, sub: f.cve });
    const c = f.context;
    if (c) for (const [k, v] of [["container", c.container], ["pod", c.pod], ["host", c.host]] as [string, string | undefined][])
      if (v && v.toLowerCase().includes(s) && !hosts.has(v)) { hosts.add(v); hits.push({ kind: "host", nav: "containers", label: v, sub: k }); }
  }
  return hits.slice(0, 24);
}

export function GlobalSearch({ inventory, findings, onOpenCve, onNavigate }: {
  inventory: Component[]; findings: Finding[]; onOpenCve: (cve: string) => void; onNavigate: (v: string) => void;
}) {
  const [q, setQ] = useState("");
  const hits = useMemo(() => searchHits(inventory, findings, q), [inventory, findings, q]);
  const groups = useMemo(() => {
    const g = new Map<Hit["kind"], [number, Hit][]>();
    hits.forEach((h, i) => { const a = g.get(h.kind) ?? []; a.push([i, h]); g.set(h.kind, a); });
    return [...g.entries()];
  }, [hits]);

  return (
    <Combobox className="gsearch" freeform value={q} placeholder="Search CVE, package, host…  (press /)"
      aria-label="Global search" expandIcon={<Search20Regular />}
      onChange={(e) => setQ((e.target as HTMLInputElement).value)}
      onOptionSelect={(_, d) => {
        const h = hits[Number(d.optionValue)];
        if (h?.cve) onOpenCve(h.cve);
        else if (h?.nav) onNavigate(h.nav);
        setQ("");
      }}
      onKeyDown={(e) => { if (e.key === "Escape") setQ(""); }}>
      {q && groups.length === 0
        ? <Option value="none" disabled text="No matches">No matches</Option>
        : groups.map(([kind, items]) => (
            <OptionGroup key={kind} label={GROUP_LABEL[kind]}>
              {items.map(([i, h]) => <Option key={i} value={String(i)} text={h.label}>{h.label} — {h.sub}</Option>)}
            </OptionGroup>
          ))}
    </Combobox>
  );
}
