# Architecture and evidence contract

## How a call becomes a finding

Suppose a checkout handler imports `yaml`. The question is whether the installed distribution matches an advisory and whether this request called the function named in that advisory. Each step adds a different piece of evidence.

| Step | Producer | What the next step can use |
| --- | --- | --- |
| Capture | Target process | Identity, time, package metadata, import paths and any recorded calls |
| Attribute | Analysis engine | An inventory component with a `ref`, version and ownership evidence. Unresolved imports stay visible. |
| Match | Selected feed | A version result. A match can exist without a recorded call. |
| Prioritize | Scoring and priority rules | The score contributions, reason and available evidence for each finding |
| Connect | Runtime graph | Relationships with an observation flag and a pointer back into the report |
| Export | CLI or authenticated API | The full report for analysis and CycloneDX for inventory exchange |

In the [worked example](../sentinel-validation/README.md), the module is `yaml`, the distribution is `pyyaml` and the recorded call is `yaml.load`. To check that all three refer to the same component, join `findings[].component_ref` to `inventory[].ref`. To check the relationship, follow the graph pointer in that same report.

The workstation has a separate path. **Scan all** groups registrations and checks product versions. **Scan this computer** samples processes and sockets. Neither captures Python call arguments or substitutes for a traced workload.

## Runtime capture and verification

The local `sentinel run` command starts a child with the selected application interpreter, removes inherited `PYTHONPATH` and `PYTHONHOME` and sets the script directory as the first import path. Install the application in that environment if it depends on a custom import path. The collector uses the standard library. The parent performs advisory correlation, optional build comparison and export after the child exits. The server accepts evidence files and never launches the submitted application.

The child profiles the current thread, including module initializers. It records symbol names and successful returns from `importlib.import_module`. A cached import may return an existing module. Other dynamic mechanisms, other threads, subprocesses and native call internals can escape the trace. The final module snapshot includes interpreter modules. A cooperative script can alter observations. Use trusted code and protect captures as sensitive data.

For each top-level import the collector resolves observed paths against distribution file lists. It hashes readable files and checks recorded SHA-256 values when available. A unique distribution must own all observed files. Missing, conflicting or changed records leave the module unresolved. A file without a recorded SHA-256 carries `hash_checked=false`. The digest describes the file at collection time. This cannot authenticate loaded bytes or defeat a modified interpreter. Legacy captures identify supplied aliases or name inference separately.

Deployment priority is separate from the score. Exact calls to advisory-listed functions take precedence, then known exploitation or a score of 70 or more, then other version matches. OSV correlation uses advisory IDs and aliases to join affected versions to known symbol rules. Unknown severity gets the fallback weight. Missing EPSS and KEV remain unknown. Changing the build changes the comparison and report digest without creating a vulnerability.

### Workload instances

The Python collector combines a random interpreter token, host, PID, start time and available container identity into `instance_id`. A fork changes the PID. A new interpreter generates a fresh token even when the PID is reused. Linux combines boot time with process start ticks. Windows reads process creation time. A Linux cgroup may expose a container ID. An explicit `SENTINEL_CONTAINER_ID` takes precedence. A collector reload can produce a new token within the same process.

The CommonJS preload generates a random per-launch ID and estimates process start from uptime. At exit it groups loaded cache entries by the nearest node_modules package directory, retaining scoped names, distinct versions and SHA-256 hashes. Unreadable entries stay unresolved. This is a cache snapshot. An observed module does not establish that a particular function ran.

A recorded start after capture is invalid. Capture time and instance identity enter the evidence digest. Replaying a bundle does not change its age. The optional age check runs after replay, so the report stays deterministic. Identity and time are supplied by the workload, which can falsify them. Preserve trusted copies separately.

### Context and intelligence

On Linux the Python collector intersects socket inodes in `/proc/self/fd` with TCP and TCP6 listeners in its network namespace. A process can share a socket. A wildcard bind alone adds no exposure points. Missing access can leave listeners unknown. The collector records the parent PID without resolving its executable. Set `SENTINEL_POD`, `SENTINEL_NAMESPACE`, `SENTINEL_NODE` and `SENTINEL_CLOUD_INSTANCE` only when known. The graph marks deployment relationships as inferred.

Online analysis submits Python distribution names and supported package versions to OSV. For matching CVE identifiers, it requests EPSS from FIRST and checks the CISA KEV catalog. The highest available EPSS and any KEV match contribute to a finding. A missing score or failed catalog download leaves the corresponding input unknown. References that suggest a public proof of concept are unverified. Replay reads saved matches without refreshing them.

## Analysis and storage

1. The application calls `sentinel_agent.capture.snapshot` in its own process. It records host, PID, process name, UTC acquisition time, inventory, imported names, mappings and context. An optional callable runs under the Python profiler on the invoking thread and newly started Python threads when supported. The capture records the observation window and exclusions. See [production controls](production.md) for the boundary between agent receipts and workload claims. The collector does not run uploaded code.
2. The fleet client sends heartbeats. With an explicit artifact or trusted directory it relays snapshots produced by cooperating workloads. Fleet results are shared with deployment viewers. **Analyze workload** submits the original bytes for a private report.
3. The [control engine](../backend/control-plane/sentinel_control/analyze.py) matches distribution versions against an explicit feed. It checks exact executed symbols first, then paths in supplied Python source. Missing required packages prevent startup. Incomplete source raises an error. Unversioned entries appear in skipped_versions.
4. [Evidence finalization](../backend/agent/sentinel_agent/evidence.py) records a stable finding ID, input and configuration digests, rule and engine versions, risk inputs, individual contributions, evidence method, confidence and recommendation. An absent target or timestamp yields an unattributed candidate. The replay gate rejects that candidate.
5. The [runtime graph](../backend/graph-engine/sentinel_graph/runtime.py) scopes node IDs to the capture digest. Each inventory row has a node even when no advisory matches. A CALLED edge records a symbol observation. REACHES represents a static path. A version match alone supports neither. The standalone graph CLI and engine 2.3 replay retain the earlier findings projection.
6. SQLite or the optional PostgreSQL backend stores the report as an owner-scoped snapshot. An update trigger rejects in-place edits. Authorized deletion remains possible. Reports → Export investigation returns the stored JSON. The replay command compares the entire reconstructed document except the database ID.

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

The score is a priority heuristic. For example, a high-severity match contributes 30. If the package loaded, add 30. An observed advisory-listed call adds 15, giving 75 when all other contributions are zero. A static path to that same function adds no further points. Check `risk_breakdown` to see which inputs actually contributed. Sum the following contributions, round to one decimal and clamp to 0–100.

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

Use the [replay guide](../sentinel-validation/README.md) for local setup. Build the API with `docker build -f infra/docker/Dockerfile.control -t sentinel-control:local .` from the repository root. The image compiles the standard-library Rust parser and installs the Python analysis packages together. Serve the frontend separately with the existing Compose or Helm configuration. Protect transport, restrict access to artifacts, persist the database and test restores. Keep SQLite local. For multi-host workers use the [PostgreSQL deployment](operations.md). The same guide describes periodic collection, Java class observation and separate Neo4j publication.

## Fleet evidence lifecycle

The fleet agent retries full captures. The store deduplicates identical capture bytes within an agent. The inventory endpoint derives changes from two retained observations of one process instance. A client can always rebuild its view from a retained full capture. Changes describe sampled presence only.

A worker claims a job under a lease and records its heartbeat. Operators can check the [queue and retry failed jobs](api-reference.md#incremental-inventory-and-queue-operations). Optional age-based cleanup runs in the worker. See [production operations](production.md) for retention boundaries and backup requirements.

External checks are explicit operator actions. EC2 verification binds a resource lookup to a verified report. Workload placement remains a separate claim. Dependency-Track receives the validated CycloneDX document when the operator requests publication. Neither action modifies the original capture.
