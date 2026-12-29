<div align="center">

# Sentinel Runtime

**Runtime Software Supply-Chain Intelligence Platform**

Static SBOMs say *"these libraries exist."* Sentinel says which ones **loaded**,
which are **reachable**, and which are **actually exploitable**, ranked by
runtime risk.

![CI](https://github.com/Th3Wol7/sentinel-runtime/actions/workflows/ci.yml/badge.svg)
· [Architecture](docs/architecture.md) · [API](docs/api-reference.md)
· [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)

</div>

---

## Export a runtime inventory

Analyze a capture and open **Runtime SBOM**. The inventory includes distributions, unresolved module names and mapped libraries even when there are no advisory matches. **Reports** offers CSV, JSON and a validated CycloneDX 1.6 JSON download for saved inventories. See the [inventory fields and replay commands](sentinel-validation/README.md#runtime-inventory).

## Verify an investigation

Use the [validation walkthrough](sentinel-validation/README.md) to collect a Python workload snapshot, generate a report and replay its findings and graph. The bundled feed contains four example packages. Missing coverage cannot establish a clean workload. Static paths and runtime observations have different meanings. Neither proves exploitation.

## Overview

A static bill of materials lists every installed dependency and floods you with
CVEs. Sentinel Runtime answers the questions that matter during an incident:

- Which dependencies were **actually loaded** into memory?
- Which **vulnerable functions** were called / are reachable?
- Is the vulnerable code reachable from the **attack surface**?
- Given runtime context (internet-exposed, root, privileged, business
  criticality), how **urgent is further investigation**?

It combines memory forensics with compromise assessment, runtime SBOM recovery,
reachability analysis, multi-ecosystem vulnerability intelligence, an attack
graph, a timeline, incident investigation, and an evidence-grounded AI assistant,
behind a central control plane, agent fleet, and dashboard.

## Features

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

## Quick start (one command, no config)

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
in `./sentinel-data`. Works offline (bundled vuln feed) and online (live feeds).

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
