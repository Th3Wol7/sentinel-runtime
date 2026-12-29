<div align="center">

# Sentinel Runtime

**Discover what software actually runs. Prioritize vulnerabilities with runtime evidence. Generate verifiable runtime SBOMs.**

Compare a CycloneDX build inventory with a Python application run. Inspect loaded packages, dynamic imports, calls to advisory-listed functions and packages with no observed activity.

![CI](https://github.com/Th3Wol7/sentinel-runtime/actions/workflows/ci.yml/badge.svg)
· [Architecture](docs/architecture.md) · [API](docs/api-reference.md)
· [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)

</div>

---

## Capture your first run

From a checkout, install Sentinel separately from the application. The example uses Python 3.12 and a small Flask workload. No server, Rust build or application edits are needed.

~~~sh
python -m venv .tools
.tools/bin/python -m pip install -r requirements.txt
python -m venv .workload
.workload/bin/python -m pip install -r sentinel-validation/web_requirements.txt
.tools/bin/sentinel run --python .workload/bin/python sentinel-validation/web_workload.py flask
.tools/bin/sentinel verify sentinel-run
~~~

On Windows use `.tools\Scripts\python.exe`, `.workload\Scripts\python.exe` and `.tools\Scripts\sentinel.exe`. Keep both environments outside source control. To use your own trusted script, select its interpreter and pass script arguments last. The script runs once with your privileges. Choose a new output directory per run.

~~~sh
.tools/bin/sentinel run --python .venv/bin/python --build build.cdx.json --online --out run-1 app.py
.tools/bin/sentinel verify run-1
~~~

- **Advisories** default to four sample packages. Use `--online` to send PyPI names and versions to OSV or `--feed rules.json` for local rules. A version match alone cannot identify a function call. Symbol coverage depends on the supplied rules.
- **Build comparison** accepts CycloneDX JSON with PyPI package URLs. Omit `--build` if unavailable. The report distinguishes missing, additional, uncertain and changed versions from activity within the observed run.
- **Outputs** include `capture.json`, `report.json`, schema-validated `runtime.cdx.json` and the applicable build and offline rules. Run `sentinel analyze --out run-2 run-1/capture.json` to reassess a capture offline. Verification replays the report and compares the exported SBOM byte for byte. Retain independent hashes of trusted inputs to detect substitution of an entire bundle.
- **Dashboard** accepts `report.json` locally. For saved history, sign in and submit `capture.json` with the same optional build and feed mode. Expand **Runtime SBOM** rows for ownership and call evidence. **Reports** exports CSV, JSON and CycloneDX for saved inventories.

### Check workload identity and freshness

Each new capture records an instance ID and acquisition time. Python records process start time on Windows and Linux when available. Set `SENTINEL_CONTAINER_ID` to the actual instance ID if the runtime hides it. Use a different value after container replacement. Fleet shows capture age separately from the upload and heartbeat.

~~~sh
.tools/bin/sentinel verify --max-age 3600 run-1
~~~

This example rejects captures older than one hour or dated in the future. Omit the flag for historical replay. Use the engine version recorded in the bundle for exact replay.

### Capture a Node.js CommonJS script

Use Node.js 22 on PATH. The collector reads loaded entries under `node_modules` from the main thread's CommonJS cache at exit. It reads package names and versions from the installed package metadata. The output includes file digests and npm package URLs.

~~~sh
.tools/bin/sentinel run --node --out node-run app.cjs
.tools/bin/sentinel verify node-run
~~~

This mode provides inventory only. ES modules, evicted entries, workers, unrequired dependencies and function calls are outside its coverage. Node snapshots do not support advisory matching, build comparison or static paths. See the [comparison corpus](docs/benchmarks.md#offline-runtime-comparison) for the tested workloads and overhead.

### How to interpret a run

The Python collector profiles the invoking thread until the script returns. A loaded module was present at snapshot time. A trace can also record code that ran and left the module cache. Dynamic imports cover successful `importlib.import_module` calls, including cached modules. A package without observed activity may still be used in a worker or an untested path. Exercise representative requests before making removal decisions.

**Fix before deployment** means an exact advisory-listed symbol appeared in the package trace. **Review before deployment** flags a score of at least 70 or a supplied known-exploitation flag. Remaining matches need applicability review. A call does not establish exploitability. See [attribution and scoring](docs/architecture.md), [benchmark results](docs/benchmarks.md) and the [verification guide](sentinel-validation/README.md).

## Additional tools and services

| Area | What |
|------|------|
| **Acquisition** | Live `/proc` (Linux) + native Windows minidump capture; ELF cores & `.dmp` (streaming, ELF mapping notes, multi-threaded, resumable, gzip snapshots); container/pod → PID resolver (docker/crictl/cgroup); CPython `sys.modules` from cores via gdb |
| **Recovery** | Python imports and native mappings. Separate Go, Java, .NET and Node inventory adapters |
| **Reachability** | Static call graph + escape analysis + runtime tracer; reflection & API-endpoint detection |
| **Vuln intel** | Multi-ecosystem OSV correlation + live EPSS + CISA KEV + advisories/PoC/maturity |
| **Risk engine** | loaded · executed · reachable · internet-exposed · root · privileged · business-criticality → one score |
| **Graph / Timeline** | Attack graph (deps, process tree, network) → JSON/Cypher; incident timeline from snapshot diffs + audit |
| **Platform** | Control plane (enroll, RBAC, MFA, API keys, LDAP/OIDC, audit, session refresh), agent fleet, investigation (search + notes), reporting (MD/HTML/CSV/PDF) |
| **Forensics** | Memory anomaly detection (injected/RWX exec, reflective loads, suspicious backing); IOC and signature scanning (optional yara-x); module integrity (SHA-256); relocation-aware inline-hook detection (ELF cores, PE minidumps); compromise verdict with evidence chain |
| **AI assistant** | Evidence-grounded answers with citations; pluggable hosted or local LLM providers |
| **Dashboard** | Left-rail navigation; posture overview, vulnerability prioritization, attack graph, memory forensics with compromise assessment, process-tree timeline, investigation, reports, and fleet; dark-first with cross-entity search |

## Architecture

```
            Agent (per node) ─────────► Control Plane ◄───────── Dashboard
   memory acquisition │ recovery        enroll/RBAC/audit        analysis · fleet
            ▼                             evidence · assist        investigate
   Reachability → Vuln Intel → Risk Engine → Attack Graph → Timeline → Reporting
```

Full detail in [`docs/architecture.md`](docs/architecture.md).

## Technology stack

- **Backend:** Python 3.9+ (stdlib-first) for analysis & services; **Rust** for
  the memory parser.
- **Frontend:** React + TypeScript + Vite.
- **Infra:** Docker, Docker Compose, Helm/Kubernetes, GitHub Actions CI.
- **Data/AI:** SQLite registry; pluggable LLM providers; OSV/EPSS/KEV feeds.

## Repository structure

```
backend/        Python packages + the Rust memory-parser (one dir per component)
  agent/ control-plane/ orchestrator/ reachability/ vulnintel/ graph-engine/
  timeline/ reporting/ runtimes/ assistant/ pycore/ memory-parser/
frontend/       React/Vite dashboard
infra/
  docker/       Dockerfiles (control, agent, dashboard)
  helm/         Kubernetes chart
docs/           architecture, api-reference, threat-model, user/plugin guides, benchmarks
scripts/        install / dev / build-images
.github/        CI workflows, issue/PR templates, CODEOWNERS, dependabot
docker-compose.yml   local stack (control plane + dashboard)
```

## Prerequisites

- Python ≥ 3.9, Rust (stable), Node ≥ 20 for local development.
- Docker and Docker Compose to run the stack.
- `gdb` and `python3-dbg`, only for CPython core recovery (`pycore`).
- Live memory acquisition on Linux (`/proc`) and Windows (minidump); offline
  dump/core parsing and the analysis/UI tooling run cross-platform.
- Images build for `linux/amd64` and `linux/arm64` (CI builds both via buildx).

## Run the dashboard

```bash
git clone https://github.com/Th3Wol7/sentinel-runtime && cd sentinel-runtime
scripts/bundle-dashboard.sh                   # builds the UI into the package
pip install ./backend/control-plane ./backend/agent ./backend/graph-engine ./backend/reachability
sentinel-up                                   # opens http://127.0.0.1:8787
```

Submit a capture from the dashboard (Analyze) to recover its runtime SBOM and
correlate it. Parsing a raw core/minidump also needs the memory-parser binary:
`cargo build --release --manifest-path backend/memory-parser/Cargo.toml`.

`sentinel-up` needs **no environment variables**: it generates and reuses local
credentials (printed on start), serves the dashboard **same-origin** from the
control plane (no CORS, no address to type), and opens your browser. State lives
in `./sentinel-data`. Analysis uses offline sample rules or optional OSV queries.

## Full installation & setup

```bash
cp .env.example .env            # only for custom secrets / external auth / AI keys
scripts/install.sh              # editable-install every Python pkg + frontend deps
cargo build --release --manifest-path backend/memory-parser/Cargo.toml
```

## Environment configuration

All runtime config is via environment variables (see [`.env.example`](.env.example)):
control-plane tokens/admin login, CORS origins, optional OIDC/LDAP, and optional
AI provider/key. Never commit `.env`; it is git-ignored.

## Development commands

```bash
scripts/dev.sh test     # run every test suite (Python + Rust + frontend build)
scripts/dev.sh build    # build the frontend + the Rust parser
scripts/dev.sh up       # docker compose up --build (control plane + dashboard)

# per component
cd backend/<name>        && pytest -q
cd backend/memory-parser && cargo test
cd frontend              && npm run dev     # http://localhost:5173
```

### Example: analyze a service
```bash
sentinel-orchestrate --snapshot workload.json --source ./app --json > findings.json
sentinel-report  -i findings.json --type executive --format pdf -o report.pdf
cat findings.json | sentinel-graph --format cypher | cypher-shell
```
See the [user guide](docs/user-guide.md) for forensics, multi-runtime, and fleet workflows.

## Testing

Every component ships tests that run in CI on every push (all green). Run them
all with `scripts/dev.sh test`, or per component as above. The `kind-e2e` and
`kind-ingress` jobs deploy the chart to a **real Kubernetes cluster** and verify
PVC durability, upgrade token preservation, and ingress routing.

## Deployment

```bash
# Local (Docker Compose)
SENTINEL_ADMIN_PASSWORD=changeme docker compose up --build   # dashboard: http://localhost:8080

# Kubernetes (Helm)
scripts/build-images.sh
helm install sentinel ./infra/helm \
  --set dashboard.enabled=true \
  --set ingress.enabled=true --set ingress.className=nginx --set ingress.host=sentinel.example.com

# Air-gapped / offline install bundle (wheels + parser binary + dashboard + chart + feed)
scripts/bundle-offline.sh                       # -> dist/sentinel-runtime-offline-<ver>.tar.gz
# on the target (no network):  tar -xzf sentinel-runtime-offline-*.tar.gz && ./install-offline.sh
```
See [`infra/helm/README.md`](infra/helm/README.md) and
[`docs/user-guide.md`](docs/user-guide.md).

## Documentation

- [Architecture](docs/architecture.md) · [API reference](docs/api-reference.md)
- [Threat model](docs/threat-model.md) · [Security policy](SECURITY.md)
- [User guide](docs/user-guide.md) · [Plugin guide](docs/plugin-guide.md) ·
  [Benchmarks](docs/benchmarks.md)
- Component docs live in each `backend/<name>/README.md`,
  [`frontend/README.md`](frontend/README.md), and [`infra/`](infra).

## Contributing & license

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
Licensed under [Apache-2.0](LICENSE).
