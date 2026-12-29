# dashboard (React)

The investigation UI for Sentinel Runtime. Built on Microsoft Fluent UI with a
custom cybersecurity design language: a left navigation rail, a dark-first theme,
a restrained cyan accent, and semantic severity colors. Vite, React, TypeScript.

## Run

```bash
npm ci
node --test tests/reports.test.mjs
npm run dev     # http://localhost:5173
npm run build   # type-check and production build to dist/
```

## Layout

A left rail groups the modules (Overview, Risk, Forensics, Infrastructure,
Investigate, Fleet) with Admin and Help in the footer. The top bar carries the
breadcrumb, a global search, the primary Analyze action, and the theme toggle.
Route modules are code-split and load on first navigation.

## Modules

- Overview: an operational posture band (severity distribution, key counts) and
  the findings to fix first.
- Vulnerabilities: a master-detail grid with Known-exploited, Reachable, and
  Loaded facets, and a full risk-factor breakdown per CVE.
- Reachability, Runtime SBOM, Exploit Prediction: contextual lenses over the same
  findings, with sortable and expandable tables.
- Attack Graph: an interactive canvas from the application through components and
  vulnerabilities to the affected code. Scroll to zoom, drag to pan, click a
  component to collapse its branch.
- Memory Forensics: recovered capture artifacts plus the compromise assessment
  (verdict, confidence, evidence chain, anomalies) from the parser and orchestrator.
- Container Awareness: the workload's container, pod, and host posture.
- Timeline: a reconstructed event timeline with a Process tree view derived from
  process-creation events.
- Case and Evidence: search the evidence index, keep case notes, ask the grounded
  assistant, and export a case to Markdown.
- Reports supports full inventory exports and [findings-only downloads](../docs/user-guide.md#report-compatibility).
- Fleet: sign in to the control plane, manage enrolled agents, operators, and keys.

## Global search

The top-bar search (press `/`) is cross-entity: a term surfaces matching
vulnerabilities, components, affected code, and hosts or containers from the
loaded findings, and selecting a result navigates to it.

## Design

Fluent UI v9 is the component foundation. A custom brand ramp and a re-tinted
neutral ramp in [`src/styles/theme.ts`](src/styles/theme.ts) give every Fluent
component the product's slate-and-cyan identity rather than the default Fluent
blue; CSS custom properties in [`src/styles/tokens.css`](src/styles/tokens.css)
drive the shell and the SVG views. Severity and system health use dedicated
semantic colors. Dark is the default; a light theme is available from the top bar.
Motion is minimal and respects `prefers-reduced-motion`.
