# Architecture

```
            Linux Agent
                 │
      Memory Acquisition Engine        (RAM, core dumps, container & k8s memory,
                 │                      Python / Java / Go / Node / .NET runtimes)
          Memory Parser (Rust)
                 │
   Runtime Dependency Reconstruction   (loaded / not-loaded / executed / injected)
                 │
    Function Reachability Analyzer     (vuln fn → called? → reachable? → internet? → priv?)
                 │
   CVE + EPSS + KEV Correlation Engine
                 │
         Risk Prioritization Engine    (Runtime Risk Score, not raw CVSS)
                 │
      Attack Graph Construction (Neo4j)
                 │
         React Investigation UI
```

## Components

### 0. Control Plane & Agent Fleet: *implemented in [`control-plane/`](../backend/control-plane/)*
Endpoint agents enroll (auto-registration with a shared token), receive a
per-agent bearer token, heartbeat (liveness → health), pull remote config, and
upload scan results. Admins list fleet health, push config, queue upgrades, and
remove agents (which revokes the token). Flask (WSGI) over SQLite, optional TLS. The
agent client (`sentinel-fleet`) reuses the recovery in component 2.

### 1. Memory Acquisition Engine
Acquires memory from RAM, core dumps, container memory, Kubernetes pods, and
language runtimes (CPython, JVM, Go, Node, .NET). Instead of `pip freeze`, it
reconstructs everything actually resident in memory. The Rust
[`memory-parser`](../backend/memory-parser/) reads live `/proc` on Linux, captures
live Windows processes natively via `MiniDumpWriteDump`, recovers file-backed
mappings and carves `PT_LOAD` memory, and parses both ELF cores and Windows
minidumps. It also runs memory forensics on a capture: anomaly detection
(injected and RWX executable regions, reflective loads, suspicious backing), IOC
and signature scanning (optional yara-x engine), module integrity against a
known-good SHA-256 set, and relocation-aware inline-hook detection for ELF cores
and PE minidumps. Container/pod targets resolve to a host PID via a hybrid resolver
(docker / crictl / cgroup; `sentinel-agent resolve`). [`pycore`](../backend/pycore/)
recovers CPython `sys.modules` from a core by walking the interpreter state via
gdb, catching in-memory-only modules no file mapping reveals.

### 2. Runtime Dependency Recovery: *implemented in [`agent/`](../backend/agent/)*
Recovers hidden imports, reflection, dynamic loading, plugin systems and
monkey-patched modules. Classifies each dependency: **Loaded / Not Loaded /
Executed / Never Executed / Removed / Injected.** The current Python agent
implements Loaded vs Not Loaded from live `sys.modules` (or a captured snapshot)
mapped against installed distributions.

#### Multi-runtime discovery: *implemented in [`runtimes/`](../backend/runtimes/)*
Beyond CPython (the agent) and native shared objects (the memory-parser), the
runtimes component recovers dependencies for **Go** (from `.go.buildinfo` in the
binary), **Java** (classpath + mapped JARs), **.NET** (`*.deps.json`), and
**Node** (`package-lock.json`).

### 3. Reachability Engine: *code-reachability implemented in [`reachability/`](../backend/reachability/)*
For each vulnerable **function** (not just library): called? reachable from the
call graph? internet-reachable? privileged? in the current process? part of a
viable exploit chain? Turns "library vulnerable" into "practically exploitable
or not." The Python engine answers the static code-reachability gates (called? /
reachable?) via an `ast` call graph; the runtime gates (internet / privilege /
process) are host facts supplied by the agent and are future orchestration.

### 4. Runtime Attack Graph (Neo4j): *implemented in [`graph-engine/`](../backend/graph-engine/)*
Builds `Application → Dependency → Loaded Module → Vulnerable Function →
Exploit Path → Affected Process → Open Port → Cloud Instance` as an interactive
graph. The engine builds the data-grounded core (app → package → CVE → function,
with a `REACHES` exploit-path edge only for reachable vulns) from orchestrator
findings and exports JSON (dashboard) or Cypher (Neo4j). Process/port/cloud
nodes attach when host context is supplied.

### 4a. Investigation Dashboard: *implemented in [`dashboard/`](../frontend/)*
React and Fluent UI dashboard with a left navigation rail and a dark-first design.
It renders the risk-ranked findings, a faceted vulnerability grid, the interactive
attack graph (the `REACHES` exploit edge shown only for reachable vulnerabilities),
a process-tree timeline, and the Memory Forensics view with the compromise verdict
and evidence chain. Cross-entity search spans vulnerabilities, components, affected
code, and hosts. Loads a bundled sample with no backend, or a
`sentinel-orchestrate --json` report.

### 4b. Timeline Reconstruction: *implemented in [`timeline/`](../backend/timeline/)*
Reconstructs a time-ordered sequence of incident events: library loaded,
process created/terminated, network connection, file opened, module injected,
and privilege escalation (from diffing process-state snapshots), plus user login
and privileged sessions (from the control-plane audit log). Snapshot diffing is
a pure function; the live collector reads `/proc`.

### 4c. Reporting: *implemented in [`reporting/`](../backend/reporting/)*
Produces executive, technical, and incident reports from findings (and timeline
events) in Markdown, HTML, CSV, and PDF, with a stdlib PDF writer so PDF export
needs no dependency. JSON export is the orchestrator's `--json`; graph export is
the graph engine; the control-plane API is programmatic access.

### 5a. Vulnerability Intelligence: *implemented in [`vulnintel/`](../backend/vulnintel/)*
Correlates dependencies from every ecosystem (PyPI, Go, npm, NuGet, Maven) with
CVEs via OSV.dev, and enriches with live EPSS (FIRST) and the CISA KEV catalog.
Feeds EPSS/KEV into the runtime risk score.

### 5b. Host-context signals: *implemented in [`agent/sentinel_agent/hostcontext.py`](../backend/agent/sentinel_agent/hostcontext.py)*
The risk engine folds in host situation: internet-exposed (a public LISTEN
socket), running as root, and privileged container (CAP_SYS_ADMIN or root-in-
container). The orchestrator collects these and passes them to `risk_score`.

### 4d. Incident Investigation: *implemented in the [control plane](../backend/control-plane/)*
A searchable evidence index (processes, libraries, CVEs, packages, memory
addresses, containers, agent scans auto-indexed), investigation notes per case,
and case export. Exposed at `/v1/search`, `/v1/notes`, `/v1/cases/{id}/export`.

### 5. AI Investigation Assistant: *implemented in [`assistant/`](../backend/assistant/)*
Evidence retrieval, not a chatbot. "Why is this critical?" → an answer grounded
*only* in the retrieved evidence (CVE, EPSS, KEV, loaded module, process, note),
with citations, or "Insufficient evidence." Works with pluggable hosted or
local LLM providers; runs server-side in the control plane (`/v1/assist`)
so the key never reaches the browser.

### 6. Exploit Prioritization
The **Runtime Risk Score** (see `agent/sentinel_agent/vulns.py`). Loaded +
internet-facing + root + public exploit + KEV dominates a raw CVSS number.

## Integration: *[`orchestrator/`](../backend/orchestrator/)*
The orchestrator runs the live pipeline: recover loaded deps (agent /
memory-parser / pycore) → match the CVE feed (agent) → check whether each
vulnerable *function* is reachable (reachability engine) → compute the runtime
risk score with the `reachable` verdict folded in. For a core dump it unions the
Rust memory-parser (file-backed) with pycore (in-memory CPython `sys.modules`)
for the most complete loaded set. A loaded-but-unreachable critical CVE
is ranked below a loaded-and-reachable lesser one.

Alongside the vulnerability pipeline, the orchestrator runs compromise
assessment: `forensics.py` normalizes memory-parser output and Volatility 3
plugin output into one evidence schema, and `assess.py` fuses that evidence with
the findings, host context, and timeline into a confidence-scored verdict with an
evidence chain. The chain ties the entry point (a reachable, known-exploited
library on an exposed host) to the in-memory artifacts and timeline events.

## Why Rust for the parser
Speed and memory safety for direct memory parsing of large dumps. Implemented in
[`memory-parser/`](../backend/memory-parser/): recovers loaded deps from `/proc/<pid>/maps`
(or a saved dump) without injecting into the target, and emits a snapshot the
agent consumes, so acquisition → recovery → CVE correlation is one pipeline.
