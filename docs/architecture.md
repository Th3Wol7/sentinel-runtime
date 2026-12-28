# Architecture and evidence contract

## Supported investigation path

1. The application calls `sentinel_agent.capture.snapshot` in its own process. It records host, PID, process name, UTC acquisition time, inventory, imported names, mappings and context. An optional callable runs once under the Python profiler on the invoking thread. The collector does not run uploaded code.
2. The fleet client sends heartbeats. With an explicit artifact it can also relay a local target snapshot to agent results. Fleet results and analyst reports have separate storage. Submit the original artifact to Analyze to create a personal report.
3. The [control engine](../backend/control-plane/sentinel_control/analyze.py) matches distribution versions against an explicit feed. It checks exact executed symbols first, then paths in supplied Python source. Missing required packages prevent startup. Incomplete source raises an error. Unversioned entries appear in skipped_versions.
4. [Evidence finalization](../backend/agent/sentinel_agent/evidence.py) records a stable finding ID, input and configuration digests, rule and engine versions, risk inputs, individual contributions, evidence method, confidence and recommendation. An absent target or timestamp yields an unattributed candidate. The replay gate rejects that candidate.
5. The [graph builder](../backend/graph-engine/sentinel_graph/build.py) attaches a finding reference to each finding-derived edge. A path applies only to its matched symbol. Only recorded calls support observed reachability. Other finding edges are inferred. Supplied event and context graphs require their own source records.
6. SQLite stores the report as an owner-scoped snapshot. An update trigger rejects in-place edits. Authorized deletion remains possible. Reports → Export investigation returns the stored JSON. The replay command compares the entire reconstructed document except the database ID.

## Scope and interpretation

| Input | What it supports |
|---|---|
| Distribution inventory | Installation in the supplied environment |
| Import names and matching metadata | Load evidence at collection time, subject to alias ambiguity |
| Profile event | Observed named call during the recorded workload |
| Static source graph | Inferred path under the entry-point model. A miss leaves dynamic dispatch unresolved |
| KEV or public exploit references | Threat context. Local exploitability remains unknown |

The Rust CLI reads Linux maps, ELF cores and Windows minidumps. The upload adapter selects a parser flag by header. Windows native capture and CPython core inspection use separate tools. Raw files alone do not identify the originating process reliably. Keep the acquisition record. Standalone inventory adapters, timeline diffs, case notes, CLI summaries and external reports are supporting material. They do not independently pass the investigation replay gate.

## Runtime scoring ruleset runtime-2

The score is a priority heuristic. Sum the following contributions, round to one decimal and clamp to 0–100.

| Factor | Points |
|---|---|
| Critical, high, medium, low, other severity | 40, 30, 15, 5, 10 |
| Load evidence | +30 |
| EPSS fraction | 20 times the supplied probability |
| KEV flag | +10 |
| Observed call or inferred path | +15 once. A static miss contributes −5 and unknown contributes 0 |
| Verified exposure in supplied context | +15. A wildcard listener alone adds zero |
| Root or privileged | +10 once |
| Critical, high, normal, low business impact | +20, +10, 0, −10 |

Missing threat data contributes zero points and supplies no negative evidence. A public PoC has no independent weight. Confidence describes support for the method, not likelihood of compromise. Version match, static path and executed symbol receive 60, 75 and 90 respectively, reduced to 30 for unattributed rows. Graph edges use 90 for observations and 50 for inferences. These values have not been statistically calibrated.

## Deployment

Use the [replay guide](../sentinel-validation/README.md) for local setup. Build the API with `docker build -f infra/docker/Dockerfile.control -t sentinel-control:local .` from the repository root. The image compiles the standard-library Rust parser and installs the Python analysis packages together. Serve the frontend separately with the existing Compose or Helm configuration. Protect transport, restrict access to artifacts, persist the database and test restores. A single SQLite writer is the intended operating model.
