# Capture and inspect a Python workload

**Which distributions belong to the target, and which of their modules did this run load?** A tool running in its own interpreter sees its own packages. To answer the question for a service, collect inside that service or launch its script with the service’s interpreter.

## Choose where to collect

| Situation | Use | Evidence |
| --- | --- | --- |
| A script or test can run to completion | [`sentinel run --python`](../../README.md#capture-your-first-run) | A replayable bundle with a target capture, analysis and CycloneDX file |
| A running service can publish snapshots | [`publish` and the fleet relay](../../docs/user-guide.md#monitor-cooperating-workloads) | Target identity, acquisition time, inventory and module residency |
| You already have a Python workload snapshot | `sentinel-agent scan` | Distribution rows with import names, status, nested vulnerabilities and maximum risk |
| You need to diagnose the collector environment | `sentinel-agent snapshot` | Module names from the CLI process itself. This lacks the target inventory required by `scan`. |

## Inspect an existing snapshot

From the repository root, install the [analysis tools](../../docs/user-guide.md#install-the-analysis-tools) and create [the validation capture](../../sentinel-validation/README.md).

```sh
sentinel-agent scan --snapshot validation-run/workload.json
sentinel-agent scan --snapshot validation-run/workload.json --json > distributions.json
```

Find `pyyaml` in the result. The import name is `yaml`. Matching names literally would miss that relationship. The scanner reads the target’s `versions`, `imports_by_distribution` and `python_top_level`. A snapshot with file evidence restricts attribution to recorded imports. A list of module names alone cannot establish the installed version.

## Interpret a row

- `LOADED` means an attributed import was present. `NOT_LOADED` means no such import was observed at capture time. Exercise startup, requests and background tasks before considering removal.
- A matching version can have several advisories. `max_risk` is the highest score among them. Zero can also mean missing coverage. Inspect `unchecked_reason`.
- A function match requires a recorded name in the advisory and a matching import for the distribution. [Scoring rules](../../docs/architecture.md#runtime-scoring-ruleset-runtime-2) explain the contributions.

The default feed contains examples. Use `--feed rules.json` for local rules or `--online` to submit package identifiers to OSV. The control plane installs `packaging` for PEP 440 comparisons. Without it the standalone scanner accepts numeric releases only.

## Check collection errors

If the CLI asks for the target inventory, regenerate the capture inside the workload. Do not fill the gap with packages from the analysis machine. For missing activity, inspect the capture time and thread coverage. A fleet heartbeat gives the last contact time of the relay.

Run `python -m pytest -q backend/agent` from the repository root.
