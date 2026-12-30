# Choose a report that preserves the evidence you need

**Will a reviewer see components without vulnerabilities?** That depends on the input. A full analysis includes inventory. An older findings array only lists matches. Changing the export format cannot restore missing inventory.

## Export the validation report

Install the [analysis tools](../../docs/user-guide.md#install-the-analysis-tools) and [generate the example](../../sentinel-validation/README.md). Run these commands from the repository root.

```sh
sentinel-report -i validation-run/investigation.json --format csv -o inventory.csv
sentinel-report -i validation-run/investigation.json --type technical --format html -o technical.html
sentinel-report -i validation-run/investigation.json --type executive --format pdf -o executive.pdf
```

Open `inventory.csv`. The header begins with `component,version,kind,state,correlation,advisories`. A component can have several advisory IDs or none. Look at correlation before interpreting a blank field.

## Pick the audience and format

| Reader | Option | What to look for |
| --- | --- | --- |
| Release owner | `--type executive` | Summary and highest priorities |
| Engineer | `--type technical` | Finding details and affected versions |
| Investigator | `--type incident --timeline events.json` | Timeline alongside findings. Supply the event array from [timeline](../timeline/README.md). |
| Spreadsheet user | `--format csv` | Component rows for an analysis with inventory, finding rows for a findings array |

Use `md` for reviewable text, `html` for a browser or `pdf` for a text-only document. For PDF, supply an output path. The [dashboard technical CSV](../../docs/user-guide.md#report-compatibility) has a different layout with one row per advisory and rows for unmatched components.

## Preserve the original

Keep the full JSON and the original capture. CSV and PDF omit information needed for replay. For a standards-based SBOM, use the [validated CycloneDX export](../../sentinel-validation/README.md#runtime-inventory).

Run `python -m pytest -q backend/reporting` to check output formats.
