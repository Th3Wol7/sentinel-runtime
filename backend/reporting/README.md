# reporting: reports & exports

Turns orchestrator findings (and, for incidents, timeline events) into reports
and exports. Stdlib only, including a built-in PDF writer, so **PDF export needs
no dependency**.

## Use

```bash
sentinel-orchestrate --snapshot workload.json --source ./app --json > findings.json

sentinel-report -i findings.json --type executive --format md
sentinel-report -i findings.json --type technical --format pdf -o report.pdf
sentinel-report -i findings.json --format csv -o findings.csv
sentinel-report -i findings.json --type incident --timeline events.json --format html -o incident.html
```

| | |
|---|---|
| **Report types** | `executive` (summary + top exposures + narrative), `technical` (full findings), `incident` (timeline + findings) |
| **Formats** | `md`, `html`, `pdf`, `csv` |

JSON export is the orchestrator's `--json`; graph export is
[`graph-engine`](../graph-engine); the control-plane HTTP API is the programmatic
access path. This component adds the human-facing report formats.

## Tests

```bash
pytest -q   # 5: executive counts, CSV round-trip, markdown content, a structurally
            # valid + searchable PDF (xref offsets verified), incident timeline
```

## Known limits

- The PDF writer is text-only (Helvetica, uncompressed), correct and portable,
  but no charts or styling. For richer PDFs, render the HTML and print it.
