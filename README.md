# Sentinel Runtime

**Runtime Software Supply-Chain Intelligence Platform**

Static SBOMs tell you *"these libraries exist."* They can't tell you which code
**actually ran**. Sentinel Runtime answers the questions that matter during an
incident:

- Which dependencies were **actually loaded** into memory?
- Which **vulnerable functions** were called?
- Is the vulnerable package **reachable** from the attack surface?
- Given runtime context, how **exploitable** is it *right now*?

It combines **memory forensics + runtime SBOM + reachability analysis + attack
graphs + CVE/EPSS/KEV correlation + exploit prediction** into one
incident-response platform.

> Motivated by MEM-SBOM research showing runtime memory analysis recovers
> dependencies static tools miss and sharply cuts false positives by flagging
> only code that actually executes.

## Status

Early scaffold. **One component is live today — the Python runtime agent** — the
rest are documented skeletons being filled in. See each component's README.

| Component | Path | State |
|-----------|------|-------|
| Runtime agent (Python dep recovery + CVE correlation) | [`agent/`](agent/) | ✅ working, tested |
| Control plane + agent fleet (enroll/heartbeat/config/results) | [`control-plane/`](control-plane/) | ✅ working, tested |
| Memory parser (Rust) | [`memory-parser/`](memory-parser/) | ✅ working, tested (CI) |
| CPython module recovery from core (gdb) | [`pycore/`](pycore/) | ✅ working, tested (CI) |
| Multi-runtime dep discovery (Go/Java/.NET/Node) | [`runtimes/`](runtimes/) | ✅ working, tested |
| Vulnerability intelligence (OSV multi-eco + EPSS + KEV) | [`vulnintel/`](vulnintel/) | ✅ working, tested |
| Reachability engine (static call-graph) | [`reachability/`](reachability/) | ✅ working, tested |
| Orchestrator (loaded→vulnerable→reachable→risk) | [`orchestrator/`](orchestrator/) | ✅ working, tested |
| Runtime execution tracer | [`reachability/`](reachability/) (`sentinel-trace`) | ✅ working, tested |
| Attack graph (JSON + Neo4j Cypher) | [`graph-engine/`](graph-engine/) | ✅ working, tested |
| Timeline reconstruction (snapshot diff + audit) | [`timeline/`](timeline/) | ✅ working, tested |
| Reporting (exec/technical/incident; MD/HTML/CSV/PDF) | [`reporting/`](reporting/) | ✅ working, tested |
| Incident investigation (search + notes) | [`control-plane/`](control-plane/) | ✅ working, tested |
| AI investigation assistant (multi-provider) | [`assistant/`](assistant/) | ✅ working, tested |
| Investigation dashboard (React) | [`dashboard/`](dashboard/) | ✅ working, builds (CI) |
| Investigation dashboard (React) | [`dashboard/`](dashboard/) | 📄 design |
| Plugins / benchmarks / paper | [`plugins/`](plugins/) · [`benchmarks/`](benchmarks/) · [`paper/`](paper/) | 📄 design |
| Deploy (Docker / Helm) | [`docker/`](docker/) · [`helm/`](helm/) | 🟡 control plane + agent fleet (CI-linted) |

## Quick start — the working slice

```bash
cd agent
python -m pytest            # 4 passing offline tests
python -m sentinel_agent.cli scan   # recover THIS interpreter's runtime deps
```

Example: on a venv with 319 installed packages, a short script only *loads* a
handful — Sentinel reports `Installed: 319   Loaded: 7   Vulnerable: 2`, so you
triage 2 real exposures instead of chasing 319 static CVEs.

Scan another process by capturing its loaded modules, then correlating:

```bash
# inside/alongside the target interpreter
python -m sentinel_agent.cli snapshot > target.json
# anywhere with the same venv
python -m sentinel_agent.cli scan --snapshot target.json --json
```

Use the live OSV.dev feed instead of the bundled sample: add `--online`.

## Runtime Risk Score

Instead of raw CVSS, each finding gets a 0–100 score that folds in runtime
reality: `severity + loaded(+30) + EPSS·20 + KEV(+10)`. A critical CVE on a
package that was **never loaded** scores far below a medium CVE on a loaded,
internet-facing one. That ordering is enforced by a test.

## Architecture

See [`docs/architecture.md`](docs/architecture.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
