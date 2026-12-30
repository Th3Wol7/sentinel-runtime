# Sentinel Runtime

**Which dependencies did this request actually use, and which vulnerabilities deserve attention first?**

A static software bill of materials (SBOM) lists the components a scanner found in a build or manifest. Sentinel Runtime adds a record of what a Python script loaded, which modules it imported dynamically and which advisory-listed functions it called. It also captures loaded Node.js CommonJS packages and JARs backing loaded Java classes.

In the [web benchmark](docs/benchmarks.md#web-workloads), Syft and Sentinel agreed on all 16 installed Python packages and versions. The Flask request loaded **12** packages. The Django request loaded **10**. Both handlers imported Requests dynamically. The same static inventory described both environments, but the two requests exercised different code.

Keep your static SBOM for release coverage. Use Sentinel alongside it when you need to decide what to patch first, investigate a deployment difference or show a reviewer what a test exercised.

[Launch Sentinel](#inspect-this-computer) · [Trace a workload](#capture-your-first-run) · [Benchmarks](#benchmark-results) · [Architecture](docs/architecture.md) · [API](docs/api-reference.md) · [Security](SECURITY.md)

## Start with the decision you need to make

| Question | Start here | What you get |
| --- | --- | --- |
| Does a Windows app need an update? | **This computer → Installed apps → Scan all** | A version check across registrations. Filter **Running** for apps with a matching process. |
| Which apps contacted public addresses? | **This computer → Running apps → Scan this computer** | Five minutes of TCP observations, peer list matches and version checks. |
| Did a specific request call a vulnerable function? | [Trace the application](#capture-your-first-run) | Imports, recorded calls and package ownership for the run you exercised. |
| Can I trust the evidence in a report? | [Replay a known example](sentinel-validation/README.md) | A repeatable check of capture, report and SBOM, including an example with a finding. |
| How do I collect from another host? | [Monitor cooperating workloads](docs/user-guide.md#monitor-cooperating-workloads) | An enrolled agent relays snapshots that the target publishes. |
| How do I automate this? | [API](docs/api-reference.md) or [plugin tools](plugin/README.md) | Authenticated analysis and exports, with separate permission for local inspection. |

**Choose the observation that can answer the question.** Windows can record an installation even when the app is closed. A process can map a library without calling the function named in an advisory. To check that call, trace the relevant workload and look for the exact symbol in `observed_calls`.

## Inspect this computer

Double-click **Start Sentinel.cmd** on Windows or run `python start.py` from the repository root. The first launch needs Python 3.10 or newer with Tk, Node.js 22.14 or newer, npm and internet access. Allow several minutes for setup. Later launches reuse `.sentinel-local/`.

In the launched tab, open **This computer → Running apps → Scan this computer**. Sentinel samples processes and TCP connections for five minutes. It checks supported versions with NVD or OSV and compares public addresses locally against Spamhaus DROP. Review evidence by process, save the JSON report and [review updates in a terminal](docs/workstation.md). Scanning never installs software. For a single process, choose **Capture libraries** to open its runtime SBOM.

- **Installed apps → Scan all** checks a fresh Windows inventory, running apps first. Built-in rules cover selected versions. Optional live NVD checks send product details externally. Expand results for evidence or inspect [raw registrations](docs/user-guide.md#review-windows-registrations).
- **[Plugin and MCP tools](plugin/README.md)** can scan the local host, analyze captures, export reports and use the configured control plane. Host access and changes require explicit configuration.
- **Folder or drive** reads Python, npm, Maven, NuGet, Composer and Windows executable metadata. Review each page before sending package identifiers to OSV.
- **HTTP requests** summarizes an app-provided HAR in your browser. It flags cleartext destinations and potentially sensitive field names. It cannot decrypt other processes’ traffic or attribute a request to a PID.

[Inspect a process, check a drive or troubleshoot startup](docs/user-guide.md#inspect-this-computer). Use the traced workflow below for imports and function calls.

## When to use Sentinel

| Developer question | Evidence to check | Next step |
|---|---|---|
| A scanner flagged a dependency. Did our service call the affected function? | Compare the matched version with `observed_calls` and the priority reason in `report.json`. | Reproduce the affected path and prioritize a patch if the call appears. |
| A plugin loads only during checkout. Did the integration test exercise it? | Look for the module in `dynamic_imports` and inspect its owning distribution. | Run the checkout path with the plugin enabled and compare it with a run without the plugin. |
| Staging behaves differently from the build. What changed? | Compare the build CycloneDX file with the target environment. Look for `runtime_only`, `build_only`, `version_changed` and `uncertain`. | Check the image, installation steps and mounted packages. A runtime-only package may be installed without being loaded. |
| Can we remove a dependency? | Find installed packages with no observed activity across representative runs. | Test background jobs, optional features and error paths before removing anything. |
| Can another engineer check the result? | Keep the capture, report, runtime SBOM and any build or rule files together. | Replay the bundle offline with `sentinel verify`. |

## Capture your first run

From the repository root, use [uv](https://docs.astral.sh/uv/) to create two Python 3.12 environments. Sentinel runs in `.tools`. The [sample application](sentinel-validation/web_workload.py) runs in `.workload` and handles one request in process. It prepares an outbound request without sending it.

```sh
uv venv --python 3.12 .tools
uv pip install --python .tools/bin/python -r requirements.txt
uv venv --python 3.12 .workload
uv pip install --python .workload/bin/python -r sentinel-validation/web_requirements.txt
.tools/bin/sentinel run --python .workload/bin/python --out flask-run sentinel-validation/web_workload.py flask
.tools/bin/sentinel verify flask-run
```

On Windows, replace `.tools/bin/python`, `.workload/bin/python` and `.tools/bin/sentinel` with `.tools\Scripts\python.exe`, `.workload\Scripts\python.exe` and `.tools\Scripts\sentinel.exe`.

Look for `Replay matched` and lines like these. The sample pins dependencies. If you change the environment, compare the package names and states before comparing counts.

```text
16 distributions | 0 advisory matches | sample rules
  requests 2.34.2  loaded / executed / dynamic requests  no_match
  sqlparse 0.6.1  installed, no activity observed  unchecked no package rules
```

`no_match` means the available rules found no match for that version. `unchecked` means Sentinel could not evaluate the package. The default offline rules cover only a small sample of packages. Check advisory coverage even when the finding count is zero.

Run the Django path in the same environment. Django now loads, while Flask shows no observed activity.

```sh
.tools/bin/sentinel run --python .workload/bin/python --out django-run sentinel-validation/web_workload.py django
.tools/bin/sentinel verify django-run
```

## Check your Python application

Choose a trusted script that exercises a real application path and exits. Sentinel runs it once with your privileges. Use the application's interpreter, put Sentinel options before the script and pass script arguments last. Each run needs a new output directory.

```sh
.tools/bin/sentinel run --python .venv/bin/python --build build.cdx.json --out release-run app.py
.tools/bin/sentinel verify release-run
```

In the dashboard, choose **Open report** and select `release-run/report.json`. Open **Runtime Graph** to explore the capture, including components without CVEs. Select a relationship to inspect the evidence behind it. In **Vulnerabilities**, use **Trace score to evidence** to follow a finding back to the same graph. For recurring snapshots, [configure a cooperating workload](docs/user-guide.md#monitor-cooperating-workloads).

Use CycloneDX or SPDX 2.3 JSON with PyPI package URLs for `--build`. Omit the option if you have no build SBOM. To check a saved capture against OSV, run the following command. It sends PyPI package names and versions to OSV, sends matching CVE IDs to FIRST for EPSS and checks the CISA KEV catalog. Replay uses the saved matches.

```sh
.tools/bin/sentinel analyze --online --build build.cdx.json --out osv-run release-run/capture.json
.tools/bin/sentinel verify osv-run
```

For private dependencies, use `--feed rules.json` in place of `--online` to supply local PyPI rules. Function matching requires rules that name the affected symbols. A version match alone cannot establish a call.

### Interpret the evidence

Sentinel maps module paths to installed distributions using package file records and checks recorded SHA-256 hashes when available. If ownership is ambiguous or a hash conflicts, the module stays visible without a package assignment.

The Python collector profiles the invoking thread until the script returns. Other threads, child processes and untested paths can use packages outside this observation.

| Evidence | What Sentinel observed |
|---|---|
| Installed | The target environment contains distribution metadata. |
| Loaded | A module was resident at snapshot time. Sentinel retains modules with unresolved ownership as separate rows. |
| Executed | The trace recorded code from the package. Module initialization can count as execution. |
| Dynamic import | A call to `importlib.import_module` succeeded, possibly for an already cached module. |
| Advisory-listed call | The trace matched a function named by an applicable advisory rule. The call alone cannot establish exploitability. |

Sentinel assigns **Fix before deployment** to an observed advisory-listed call. Without such a call, a known exploitation flag or a risk score of at least 70 triggers **Review before deployment**. Other matches receive **Review applicability**. See the [scoring model](docs/architecture.md) and the [test that checks exact calls and rejects a modified SBOM](backend/control-plane/tests/test_runtime.py).

## Capture a Node.js CommonJS script

With Node.js 22 on your path, run a CommonJS application that loads packages from `node_modules`.

```sh
.tools/bin/sentinel run --node --out node-run app.cjs
.tools/bin/sentinel verify node-run
```

Sentinel reads the main thread's CommonJS cache at exit and records package names, versions, file hashes and npm package URLs. Use `--esm` instead of `--node` on Node 22.15+ or 24+ for ES module load events alongside the cache. Worker threads and evicted CommonJS entries can be missed. A load does not prove a particular function executed.

Use `sentinel run --ruby` or `sentinel run --php` for cooperative RubyGems or Composer inventory. For npm and unambiguous Maven coordinates, [synchronize an exact-version OSV snapshot](docs/operations.md#check-runtime-packages). [Operations](docs/production.md) covers queue health, retention, upgrades and recovery. [Integrations](docs/operations.md#verify-a-cloud-resource-or-publish-an-sbom) covers EC2 resource checks and Dependency-Track submission.

## Compare deployments and monitor services

Save one report per release under the same account. Select the new run in **My analyses**, then choose the previous run under **Reports → Compare current inventory with**. For automation, use `GET /v1/reports/{before}/compare/{after}` with the previous release ID first and the new ID second. Follow a newly loaded dependency back to its capture in Agent Fleet. Compare runs with similar traffic since an unvisited path can leave a dependency absent from one sample.

The [operations guide](docs/operations.md) covers periodic Python and CommonJS snapshots, JVM instrumentation, case history, fleet policy, PostgreSQL workers and verified Neo4j publication.

## Verify and share a runtime SBOM

Each bundle contains the following files.

| File | Contents |
|---|---|
| `capture.json` | Target process identity, acquisition time and collected evidence |
| `report.json` | Full inventory, coverage, findings, priority reasons and optional build comparison |
| `runtime.cdx.json` | Schema-validated CycloneDX 1.6 JSON with runtime properties, including components without CVEs |
| `build.cdx.json` and `feed.json` | Build input when supplied and rules for offline analysis |

Review the target identity, capture time and advisory coverage in `report.json` before making a release decision. Use the recorded engine version for exact replay. `sentinel verify` reconstructs the report and compares the regenerated CycloneDX export byte for byte. A successful replay checks consistency. Keep trusted hashes separately so you can detect replacement of the entire bundle.

For a release check, `.tools/bin/sentinel verify --max-age 3600 release-run` also rejects captures older than one hour or dated in the future. A fresh capture has its own process identity and timestamp.

## Benchmark results

The [engine 2.4 regression run](docs/benchmarks.md#engine-24-regression-run) reproduced the package counts below and checked the graph against the capture. The [offline comparison](docs/benchmarks.md#offline-runtime-comparison) used engine 2.3 on Linux under WSL with Python 3.12.16 and Node.js 22.24.0. Each row covers one workload path. Times are median wall times and ranges over five alternating pairs after warm-up.

| Workload | Static packages | Loaded packages | Unexpected / missed packages | Plain run, ms | Full offline run, ms |
|---|---:|---:|---:|---:|---:|
| Flask | 16 | 12 | 0 / 0 | 406 (377 to 423) | 3,742 (3,612 to 4,563) |
| Django | 16 | 10 | 0 / 0 | 670 (582 to 840) | 5,503 (4,784 to 6,041) |
| CommonJS | 3 | 2 | 0 / 0 | 86 (71 to 99) | 3,076 (2,795 to 3,730) |

Counts include packages only. The Python snapshots also retained 148 Flask module rows and 161 Django module rows without a distribution owner, including standard library modules.

The Python reference matched module files from an unprofiled process against installed package records. The CommonJS fixture loaded `ms` at startup and `picocolors` in a later callback. It left `is-number` out of the cache. These checks measure package residency on those paths. They do not establish general detection rates or vulnerability coverage.

The full command includes startup, the workload, collection, hashing, offline analysis, SBOM validation and file writes. Replay runs separately. Budget several seconds for these short test runs. The timings do not measure continuous service overhead or compare Sentinel's speed with Syft.

[Reproduce the benchmark](docs/benchmarks.md#reproduce-on-linux) · [CPU and memory results](docs/benchmarks.md#cost-of-an-offline-run) · [Validation scenarios](sentinel-validation/README.md)

## Run the dashboard

For a manual setup after tracing a workload, build the dashboard with Node.js 26 and npm. Start the local server from the repository root.

```sh
npm --prefix frontend ci
npm --prefix frontend run build
.tools/bin/sentinel-up
```

In [the local dashboard](http://127.0.0.1:8787), choose **Open report** and load `flask-run/report.json`. Expand a **Runtime SBOM** row for ownership and call evidence. For per-user history, sign in on **Fleet** and submit `capture.json` with the same build and advisory settings. Switch saved runs with **My analyses** in the top bar. Open **Reports** for CSV and JSON downloads. Select a saved report with inventory to enable **CycloneDX 1.6 (JSON)**.

`sentinel-up` generates local credentials on first launch and reuses them. Keep `sentinel-data/`, captures and report bundles out of source control.

## Protected deployments

Read the [production pilot guide](docs/production.md) before connecting real workloads. It covers the TLS proxy, persistent database, agent receipts, isolated jobs, snapshot freshness, restore procedure and risk evaluation. The standard quick start uses sample rules. Use `sentinel-sync` for an approved set of exact Python package versions. Missing observations and unchecked versions cannot establish safety.

## Development and deployment

The [CLI](backend/control-plane/sentinel_control/runtime.py) runs without a server or a Rust build. The [user guide](docs/user-guide.md) covers separate fleet and memory acquisition workflows. Raw core and minidump analysis requires the [Rust parser](backend/memory-parser).

| Task | Start here |
|---|---|
| Install development dependencies and run tests | [Contributing](CONTRIBUTING.md), [install script](scripts/install.sh) and [test commands](scripts/dev.sh) |
| Run the stack locally | [Docker Compose](docker-compose.yml) and [environment settings](.env.example) |
| Deploy on Kubernetes | [Helm chart and deployment guide](infra/helm/README.md) |
| Integrate with Sentinel | [API reference](docs/api-reference.md) and [plugin guide](docs/plugin-guide.md) |
| Review trust boundaries | [Architecture](docs/architecture.md), [threat model](docs/threat-model.md) and [security policy](SECURITY.md) |

[Code of conduct](CODE_OF_CONDUCT.md) · [Apache 2.0 license](LICENSE)
