# dashboard — React Investigation UI

Visualizes the attack graph and risk-ranked findings from the orchestrator.
Vite + React + TypeScript, no UI framework — hand-written design system.

## Run

```bash
npm install
npm run dev       # http://localhost:5173
npm run build     # type-check + production build to dist/
```

## Data

Renders a bundled sample with zero backend. Load real findings with **Load
findings JSON** — the output of `sentinel-orchestrate --json` (an array of
findings). Hover a finding to trace its path through the attack graph; the
`REACHES` edge is drawn only for reachable vulnerabilities.

## Design

Single hue (212), serif display (Fraunces) over IBM Plex Sans/Mono, dark
"forensic instrument" tone. Deliberate choices baked into
[`src/styles/tokens.css`](src/styles/tokens.css):

- One hue throughout; urgency shown in words (Critical / Severe / Elevated /
  Latent) and weight, never a second colour.
- Grouping by space and surface, not dividing lines.
- Slashed, tabular numerals for figures; no thin weights on small text.
- Multi-stop eased gradients; highlights that extend past the text; hanging
  quote mark; pinned shadows on coloured fills; buttons never wrap.
- `100svh` so mobile chrome doesn't jank the layout; `overflow-x: hidden` so
  nothing scrolls sideways; focus ring always present (`:focus-visible`).
- Reveal animations use transform/opacity only (comfortably above 24 fps) and
  respect `prefers-reduced-motion`.

Open Graph / Twitter meta and a preview image live in
[`index.html`](index.html) and [`public/preview.svg`](public/preview.svg).
