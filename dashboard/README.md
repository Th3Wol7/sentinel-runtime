# dashboard — React Investigation UI

Visualizes the attack graph and risk-ranked findings from the orchestrator.
Vite + React + TypeScript, no UI framework — hand-written design system.

## Run

```bash
npm install
npm run dev       # http://localhost:5173
npm run build     # type-check + production build to dist/
```

## Views

- **Analysis** — renders a bundled sample with zero backend, or **Open report**
  loads `sentinel-orchestrate --json`. Select a vulnerability to trace its path;
  the exploit-path edge is drawn only for reachable ones.
- **Fleet** — connects live to the [control plane](../control-plane) (operator
  supplies the address + admin key at runtime). Lists enrolled agents with
  health, version, last-seen, and their latest reported scan; polls every 5s;
  can request an agent upgrade or remove an agent. The control plane must allow
  this origin via `SENTINEL_CORS_ORIGINS`.

## Design

Styled as a standard mid-2010s Microsoft desktop forensic tool (think MMC /
Event Viewer): light Segoe UI chrome, blue accent bar, a command bar, a column
list view, a relationship pane, and a status bar. Tokens in
[`src/styles/tokens.css`](src/styles/tokens.css):

- **Plain language only** — no code, identifiers, JSON, or CLI jargon anywhere
  in the UI. Routine names are humanized; statuses read as sentences
  ("Active in memory", "The affected code runs during normal operation").
- Single hue (212): neutral grays + one Windows-blue accent. Severity is shown
  in words and a same-hue swatch, never a second colour.
- Tabular numerals; no thin weights on small text; buttons never wrap.
- `100svh` so mobile chrome doesn't jank; `overflow-x: hidden` + a responsive
  list reflow so nothing scrolls sideways or clips; classic dotted focus ring,
  always present. Motion is minimal and respects `prefers-reduced-motion`.

Open Graph / Twitter meta and a preview image live in
[`index.html`](index.html) and [`public/preview.svg`](public/preview.svg).
