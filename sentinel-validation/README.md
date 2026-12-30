# Replay a Sentinel investigation

**Can another engineer reproduce a finding from the same bytes?** This exercise creates an isolated test case with a known answer. It lets you check collection, version matching, scoring, graph construction and export before trusting results from an unfamiliar service.

Use Python 3.12 in a fresh virtual environment from the repository root.

~~~sh
python -m pip install ./backend/agent ./backend/reachability ./backend/graph-engine ./backend/vulnintel ./backend/control-plane
python sentinel-validation/evaluate.py --output validation-run
python -m sentinel_control.replay validation-run/workload.json --verify validation-run/investigation.json
~~~

The output directory must be new. The first command after installation starts a separate Python workload. It imports an inert test module with synthetic distribution metadata and calls its harmless load function. No vulnerable implementation runs. The expected result includes one observed call to yaml.load, a scored advisory, an evidence ID and a `CALLED` edge in the runtime graph. A new run has a different PID and acquisition time. Replaying the same bytes should give the same digest.

## Check the answer

1. Open `validation-run/investigation.json`. Find `CVE-2020-14343` in `findings`. The sample reports `pyyaml` version `5.3`, `yaml.load` in `observed_calls` and **Fix before deployment** with a score of **100**. These values describe the synthetic exercise.
2. Match the finding’s `component_ref` to `inventory[].ref`. This step connects the advisory to the exact component. The inventory also contains observations without findings.
3. In `graph.edges`, find `CALLED`. Follow its `evidence_source` inside this report. The edge records a call. Whether untrusted input reached that call is a separate question.
4. Check for `Replay matched`. Keep the original files together. If verification fails, compare the capture, rules, build inputs and tool versions before collecting anything new. A new run cannot replace missing evidence from an earlier one.

You can also use the standard bundle workflow with the same capture and sample rules.

```sh
sentinel analyze --out example-run validation-run/workload.json
sentinel verify example-run
```

Open `example-run/report.json` in the dashboard. Keep `capture.json` for replay and `runtime.cdx.json` for SBOM consumers. The example output directory must be new.

## Test the packaged service

For a packaged end-to-end check on Linux or a Docker host, run these commands in a POSIX shell.

~~~sh
docker build -f infra/docker/Dockerfile.control -t sentinel-control:local .
docker run --rm -i --network none --entrypoint python sentinel-control:local - < sentinel-validation/image_check.py
~~~

This runs a separate application process, the installed Flask test client, SQLite storage, report retrieval, graph replay and an independent Rust maps fixture. The Java classpath, container inventory and KEV cases in evaluate.py are synthetic input tests. The patched case checks the fixed-version boundary and retention of the installed component in CycloneDX. See [expected findings](expected-findings/expected.json) and [recorded results](benchmark-results/results.json).

## Runtime inventory

`POST /v1/analyze` and the owner-scoped `GET /v1/reports/<id>` return the same inventory. Each component has a stable `ref`. Findings join by `component_ref`. The history endpoint counts components separately from findings. Reports saved before inventory support retain their original payloads. To generate their SBOM, analyze the original capture again. A list of findings alone cannot establish inventory.

- A distribution carries the supplied version when available. Python package names that differ only in case or separator spelling share one identity. Conflicting versions for that identity fail analysis.
- New snapshots require file ownership evidence. Legacy snapshots use supplied aliases or a labelled name inference. Ambiguous or unmapped imports stay separate as modules, which may include standard library or workload code. Native mappings stay separate as shared objects. These observations do not establish package ownership.
- `installed` requires an installation inventory. `loaded` describes snapshot imports or mapped libraries. `executed` records a traced call in a module, which may have left memory before capture. Null indicates missing evidence. Execution of a particular vulnerable function needs its own trace match.
- `matched` and `no_match` apply only to the selected advisory feed. `unchecked` includes unversioned items, versions unsupported by the offline matcher, unresolved imports and native libraries. Empty findings do not establish safety.

Download `GET /v1/reports/<id>/cyclonedx` with the same bearer token as the report, or run the following after the validation commands above.

~~~sh
python -m sentinel_control.replay validation-run/workload.json --verify validation-run/investigation.json --cyclonedx verified.cdx.json
~~~

The exporter validates [CycloneDX 1.6 JSON](https://cyclonedx.org/docs/1.6/json/) offline before writing. Each component uses its inventory reference as `bom-ref`. Distribution names eligible for PyPI identifiers receive package URLs. Advisory references point to affected components. Sentinel properties retain observation state and evidence identifiers. No dependency edges are inferred. The API returns HTTP 422 for missing inventory or validation failure. Schema validation checks structure only.

The dashboard technical CSV includes a row per advisory or one row with blank advisory fields for a component without matches. The separate `sentinel-report` CLI accepts the full analysis JSON and groups advisory IDs per component in CSV. Findings-only inputs keep the older CSV format.

## Use a real workload

In an authorized Python workload with the agent package installed, call the following after normal initialization. Pass a callable to snapshot only when running that callable once is intentional. The collector uses the Python standard library. See the [script workflow](../README.md#capture-your-first-run) to run without installing Sentinel in the target.

~~~python
import json
from sentinel_agent.capture import snapshot

with open("workload.json", "x", encoding="utf-8") as stream:
    json.dump(snapshot(), stream, sort_keys=True)
~~~

Retain the original file under access control. Record its SHA-256 independently. Submit it in Analyze, optionally with a matching source ZIP. Select Reports → Export investigation. Supply those exact files for replay.

~~~sh
python -m sentinel_control.replay workload.json --source app.zip --verify investigation.json
~~~

Pass `--build build.cdx.json` for the exact build used at analysis. Omit --source if no archive was submitted. For a local report use --out instead of --verify. Pass the same --feed JSON on generation and verification for custom offline rules. Bundled rules demonstrate four packages. Online replay checks saved matches rather than requerying a changing service. It does not authenticate the original feed.

A matching digest establishes consistency with the supplied inputs. It does not authenticate the process, prove complete coverage or establish exploitation. Strict report replay rejects missing identity, timestamp or partial coverage. The bundle command `sentinel verify` accepts partial coverage, labels it and verifies consistency only. Raw maps, dumps and unbound module lists support exploratory analysis only. Avoid sharing real snapshots publicly.

## Negative checks

Change a risk value, remove a graph reference, change the artifact or substitute source bytes. Verification must fail. The regression suite also checks collector rejection, missing target identity, unsupported answers and multiple candidate functions.

~~~sh
python -m pip install pytest
python -m pytest backend/control-plane/tests/test_provenance.py
~~~

## Local release checks for engine 2.4

Use a fresh checkout, an active Python 3.12 virtual environment and Node.js 22.14 or later. Run `python -m pip install -r requirements.txt pytest` from the repository root. Run each argument array in the [release checks](../.readiness/plan.json) from that directory. Require a zero exit and no skipped tests. The [lock](../.readiness/lock.json) records the SHA-256 of the plan.

| Check | What to verify |
|---|---|
| capture-proof | The target PID, observed call, report path and original digest agree. The CycloneDX component references match inventory. |
| inventory-graph | Components survive a zero-finding analysis. Altered evidence fails replay. Engine 2.3 still replays. |
| fleet-access | Original bytes round-trip with authorization. Other agents cannot supply the capture ID for a different agent. Personal history survives reopening the database and denies other owners. |
| feed-loss | Simulated outages leave missing inputs unknown. Replay uses recorded matches. |
| fleet-retry | Directory polling skips self and foreign targets and retries failed uploads without refreshing capture time. |
| report-import | Older report shapes import. Invalid graph references fail. |
| production-controls | Compare API and worker results across refresh and restart. Test thread observation, missing and changed receipts, age limits, oversized requests, queues and replayed priority controls. |
| runtime-operations | Check ordered observations across process instances, owner isolation and worker claims, inventory changes, policy validation and release staging. |

The operations check extends the local contract because durable jobs and fleet policy cross process boundaries. Run `python sentinel-validation/collectors.py` with a JDK, Node and the Python packages installed to check actual runtimes. With local Docker and the [optional database drivers](../docs/operations.md), run `python sentinel-validation/storage.py` to check four workers, immutable private reports, replay and repeated graph publication. It starts disposable PostgreSQL and Neo4j instances on loopback and removes their containers and volumes on exit. Exercise supervisor installation and container routing separately. See the [load and large-file methods](../docs/benchmarks.md).

These checks cover the local CLI, control plane and report reader. Test the deployed dashboard and routing separately. The fixtures use synthetic workloads and simulated feed responses. They cannot establish production capacity, independent publisher identity, external TLS termination or availability of third-party services.

### Protected release scope

The original seven local checks remain in the contract. The eighth covers the new feed, worker, collector and serving boundaries introduced after a61a150. Use the [production guide](../docs/production.md) for TLS, database recovery and independent risk evaluation. The target for the frozen checks is an isolated local installation.

| Consumer and producer | Counterexample and expected outcome | Impact | Additional proof |
|---|---|---|---|
| API and worker read synchronized OSV matches | A second refresh removes a match. The already queued job retains its first digest, and a subsequent outage does not replace the second snapshot. | High | Monitor real refresh age and coverage. |
| Fleet and graph read agent evidence | Alter the binding or omit the receipt. Production rejects the request before recording results. Replay checks the original bytes. | High | Protect keys and verify namespace assumptions on each host. |
| Python report reads profile output | A call runs in a new thread. Its name appears while a plain snapshot reports inventory only. | High | Test target-specific thread pools and subprocess workloads. |
| Private report and shared fleet access | A viewer can analyze personal evidence but cannot list the fleet in production. | High | Verify identity provider policy separately. |
| API and worker save results | Oversized input fails before processing. An expired feed blocks new submissions but preserves saved results. | High | Rehearse proxy limits and backup restores. |
| Reviewer compares priorities | Known synthetic misses and unnecessary escalations remain visible. A changed capture invalidates the review. | High | Obtain independent labels before treating scores as calibrated. |
