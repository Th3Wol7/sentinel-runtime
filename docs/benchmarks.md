# Benchmarks

## Choose a measurement

| Question | Evidence | Limit |
| --- | --- | --- |
| Did the collector identify the expected loaded packages? | [Offline comparison](#offline-runtime-comparison) | Expected sets belong to the fixtures. Unresolved imports remain separate. |
| Does the same installation behave differently under two handlers? | [Web workloads](#web-workloads) | The request paths differ. Other routes can load more code. |
| How much time does collection add? | [Offline run cost](#cost-of-an-offline-run) | Separate workload time, capture time and analysis time. Compare runs on the same machine. |
| Does the engine support its findings? | [Investigation validation](#investigation-validation) | Tests known cases, including a patched control. |
| How does the service behave under load? | [Fleet measurements](#fleet-and-large-core-measurements) and [drills](#operational-drills) | Reproduce against your database, host limits and workload before sizing a deployment. |

**Read the unit before comparing totals.** A distribution can own several imports. An unresolved import may be application code or a standard library module. Count a true positive when a detected identity belongs to the expected set, a false positive when it is outside that set and a false negative when an expected identity is missing. Precision divides true positives by all positives. Recall divides true positives by all expected positives. A false-positive rate also requires a defined set of true negatives.

The tables record earlier measurements on project machines. The commands below reproduce the method. Timing and live advisory results can change.

## Engine 2.4 regression run

The same offline corpus below returned 12 Flask, 10 Django and 2 CommonJS package matches with zero false positives or misses against the fixture lists. The unresolved row counts stayed at 148, 161 and 0 respectively. On Windows, Syft agreed on all nine inventory versions. All six resident packages, seven module executions and six explicit calls matched the inventory fixture. The online web run matched pip-audit on both clean pins and all eight historical advisories.

| Distributions | Linux capture / analysis (ms) | Windows capture / analysis (ms) |
|---:|---:|---:|
| 9 | 25.17 / 3.32 | 106.71 / 3.66 |
| 109 | 66.75 / 15.67 | 187.94 / 7.47 |
| 1,009 | 293.00 / 51.58 | 754.45 / 31.47 |

These are local medians under concurrent build load, including ARM64 emulation. Use them as regression smoke results only. The five offline validation scenarios also passed. The Python scenario checks the called function, target PID, finding ID, report pointer and artifact digest.

## Offline runtime comparison

Engine 2.3, Linux on WSL, eight logical CPUs, CPython 3.12.16 and Node.js 22.24.0. Each script ran once per process. The Python static baseline was the 16 pinned distributions below. The CommonJS baseline was a three-package npm lock. The collector ran without live advisory calls.

| Workload | Static packages | Loaded TP / FP / FN | Precision | Recall | Unresolved resident rows |
|---|---:|---:|---:|---:|---:|
| Flask | 16 | 12 / 0 / 0 | 100% | 100% | 148/160 (92.5%) |
| Django | 16 | 10 / 0 / 0 | 100% | 100% | 161/171 (94.2%) |
| CommonJS | 3 | 2 / 0 / 0 | 100% | 100% | 0/2 (0%) |

Precision and recall describe package residency on these paths only. The Python reference intersects unprofiled module files with distribution records. CommonJS explicitly requires `ms`, loads `picocolors` inside a later event-loop callback and asserts `is-number` stays out of the cache. Every measured run checked the loaded set and package versions, then replayed the bundle separately.

The last column counts loaded module rows without distribution ownership divided by all loaded inventory rows. The Python snapshot retains interpreter, standard library and application modules. CommonJS inspects only cached files under node_modules. The two fractions have different scopes. A high Python fraction does not mean that most pinned packages were missed.

### Cost of an offline run

Each cell gives the median [minimum, maximum] over five alternating pairs after one warm-up pair. The full command includes startup, the workload, collection, metadata, hashing, offline analysis, CycloneDX validation and writes. Plain runs only launch the workload. Verification runs outside the timed interval.

| Workload | Mode | Wall ms | CPU ms | Peak tree RSS MiB |
|---|---|---:|---:|---:|
| Flask | Plain | 406 [377, 423] | 404 [377, 421] | 42.6 [42.6, 42.6] |
| Flask | Full | 3742 [3612, 4563] | 3736 [3605, 4554] | 97.1 [97.0, 97.2] |
| Django | Plain | 670 [582, 840] | 668 [580, 834] | 53.8 [53.7, 53.8] |
| Django | Full | 5503 [4784, 6041] | 5497 [4780, 6029] | 108.4 [108.3, 108.4] |
| CommonJS | Plain | 86 [71, 99] | 71 [67, 95] | 43.9 [43.7, 44.6] |
| CommonJS | Full | 3076 [2795, 3730] | 3062 [2792, 3724] | 96.8 [96.6, 96.9] |

Median full minus plain CPU time was 3332, 4829 and 2991 ms respectively. Peak RSS increased by 54.5, 54.6 and 52.9 MiB. Linux child resource accounting supplies user and system CPU for completed process trees. The harness samples summed resident memory every 5 ms. Shared pages can count twice and brief peaks can escape sampling.

The host was also installing frontend dependencies. Starting Linux load averages were 0.78, 0.55 and 0.88. An earlier development run recorded median full wall times of 1431, 2062 and 1434 ms. These measurements vary with host load and build revision. A separate Flask profile showed that importing the SBOM exporter took more time than the workload subprocess. These measurements describe short CLI runs and cannot predict continuous service overhead.

### Reproduce on Linux

From the repository root, use a clean environment with Node.js 22, npm and uv. Install the measurement library only in the tools environment.

~~~sh
uv venv --python 3.12 .tools
uv pip install --python .tools/bin/python -r requirements.txt psutil==7.2.2
uv venv --python 3.12 .benchmark
uv pip install --python .benchmark/bin/python -r sentinel-validation/web_requirements.txt
npm install --prefix .benchmark/js --ignore-scripts --save-exact ms@2.1.3 picocolors@1.1.1 is-number@7.0.0
PATH="$PWD/.tools/bin:$PATH" .tools/bin/python sentinel-validation/corpus.py --python .benchmark/bin/python --node-root .benchmark/js
~~~

Output arrays list wall time, CPU time and peak RSS in that order. Each triple contains the median, minimum and maximum. A failed process, unstable inventory, failed replay or mismatched reference stops the run.

## Web workloads

On 2026-12-28 the installed CLI ran one in-process HTTP request each through Flask and Django on Windows with CPython 3.12.0. Each handler called `importlib.import_module("requests")` and prepared a request without sending it. Both captures attributed Requests to its distribution and recorded the dynamic import. Offline replay matched both reports and both validated CycloneDX exports.

| Workload | Installed names and versions matching Syft | Loaded TP | FP | FN | TN | Plain run | Full online run |
|---|---:|---:|---:|---:|---:|---:|---:|
| Flask | 16/16 | 12 | 0 | 0 | 4 | 1,006 ms | 14,791 ms |
| Django | 16/16 | 10 | 0 | 0 | 6 | 1,699 ms | 17,266 ms |

For each application the reference process ran without profiling, froze all resident module file paths, then intersected those paths with each installed distribution's file list. A true positive is a distribution present in both loaded sets. A true negative is one absent from both within the 16 pins. This check uses a separate procedure but shares the installed metadata. Syft 1.58.0 scanned the target site-packages directory once and supplied the build CycloneDX. File components are excluded from the package comparison.

Sentinel with OSV and pip-audit 2.10.1 with its default feed each returned zero advisories for the pins. For a separate synthetic `requests==2.25.0` version record they returned eight each with no unmatched identifiers after matching on package and overlapping advisory IDs or aliases. The historical version was never installed or executed. This checks scanner agreement, not completeness of either feed. Live advisory data can change.

These are single wall-clock samples during concurrent builds. The full run includes interpreter startup, profiling, hashing, build comparison, sequential OSV queries, schema validation and disk output. It excludes Syft, pip-audit and verification. The difference cannot isolate profiler overhead. The measurements cover one code path per framework, not sustained throughput or general detection rates.

### Reproduce

Install the CLI as in the [quick start](../README.md#capture-your-first-run). The benchmark uses `uvx pip-audit` and Syft. Use an unseeded target so pip itself does not change the pinned inventory. Run from the checkout with network access for both advisory services.

~~~sh
uv venv --python 3.12 .benchmark
uv pip install --python .benchmark/bin/python -r sentinel-validation/web_requirements.txt
python sentinel-validation/web_benchmark.py --python .benchmark/bin/python --sentinel .tools/bin/sentinel --syft /path/to/syft
~~~

For Windows substitute `.benchmark\Scripts\python.exe` and `.tools\Scripts\sentinel.exe`. The runner fails on inventory, load, attribution, dynamic import or replay errors. It prints scanner differences for review. The separate [control tests](../backend/control-plane/tests/test_runtime.py) exercise inert affected functions, file shadowing, hash mismatches, comparison states and tamper detection.

## Runtime inventory

In a clean checkout, before an editable install adds package metadata, run the following. Omit the Syft path to skip the static inventory comparison.

~~~sh
python -S sentinel-validation/inventory_benchmark.py /path/to/syft
~~~

Engine 2.2 recovered all nine synthetic distributions and versions. Syft 1.58.0 returned the same package set on Windows. Six packages were resident at snapshot time, with six true positives, three true negatives and no errors. A seventh package ran code and left the module cache. The import-only control executed its module initializer without calling the test function. The unowned module remained visible independently of the nine distributions.

These are median wall times in milliseconds over seven warm runs. The fixture adds metadata-only distributions after the nine-package check. Capture includes installed metadata lookup. Offline analysis includes JSON parsing, inventory, matching, scoring and graph construction. It excludes HTTP, storage and CycloneDX serialization.

| Distributions | Windows capture | Windows analysis | Linux capture | Linux analysis |
|---:|---:|---:|---:|---:|
| 9 | 228.54 | 3.95 | 64.09 | 13.29 |
| 109 | 381.57 | 9.30 | 75.65 | 11.38 |
| 1,009 | 1,726.27 | 27.57 | 564.75 | 66.69 |

Windows used Python 3.12.0 and Linux used Python 3.10.12 under WSL on the same machine during local builds. Treat the timings as local observations. Filesystem, Python version and concurrent load vary.

## Investigation validation

Install the [validation dependencies](../sentinel-validation/README.md) and run `python sentinel-validation/evaluate.py` from the checkout. The [results](../sentinel-validation/benchmark-results/results.json) compare exact advisory identifiers to fixture expectations and record missing and unexpected IDs. A fresh application process supplies the Python observation. Java and container cases use deterministic metadata. The KEV check reuses the Java record. The patched control expects an empty findings list and a versioned component in both the inventory and validated CycloneDX export.

Record source revision, Python version, OS and dependency versions with each independent run. Compare hashes only for replays of the same capture. A new process produces a fresh identity and time. Measure wall time, peak memory, parser bytes read and concurrent request latency separately. No fixture result estimates population-wide false positives, incident risk or throughput.

## Memory parser scale (earlier measurements)
Streaming the ELF header + `NT_FILE` note instead of loading the file makes
`--core` primarily dependent on header and mapping-note size for this fixture.

| Core size | Wall time (warm) | Peak RSS |
|-----------|------------------|----------|
| 1 GB (sparse) | **~0.01 s** | **single-digit MB** |
| 8 GB (sparse) | **~0.01 s** | **single-digit MB** |

```bash
# build a valid sparse core with a small NT_FILE note, then:
/usr/bin/time -v sentinel-memory-parser --core big.core --format json
```
Identical cost at 1 GB and 8 GB is the point: `NT_FILE` recovery seeks to the ELF
header + the small note and never reads `PT_LOAD`, so these figures do not measure a full scan. Absolute peak RSS is
platform-dependent (~2 MB on Linux, ~6 MB on Windows); the first cold-cache open
can add a fraction of a second. `--scan-memory` streams `PT_LOAD` in 1 MB chunks
(flat memory) and parallelizes with `--threads`.

## Fleet and large core measurements

Run from the repository root with the Python requirements installed. For the second command supply the release parser and a small Linux x86-64 ELF core from a disposable process with libc mappings. Use a filesystem that supports sparse files.

```sh
python sentinel-validation/fleet_benchmark.py --agents 1000 --clients 8
python sentinel-validation/fleet_benchmark.py --agents 10000 --clients 8
python sentinel-validation/large_core.py /path/to/sentinel-memory-parser /path/to/fixture.core --scan
```

Local WSL Linux with eight logical CPUs, during other builds. Each row summarizes five rounds. All counts and evidence checks must pass.

| Measurement | Median | Min to max |
|---|---:|---:|
| Heartbeats per second | 174.68 | 165.06 to 185.63 |
| Per-round heartbeat p95 (ms) | 58.97 | 51.60 to 69.74 |
| Upload through report verification (s) | 1.80 | 1.78 to 2.01 |
| 32 GiB sparse mapping recovery (ms) | 4.30 | 2.22 to 11.88 |
| 64 GiB sparse mapping recovery (ms) | 8.26 | 2.09 to 20.73 |

Repeating with 10,000 agents and eight clients yielded 109.30 heartbeats/s (79.89 to 138.03), a median per-round p95 of 156.52 ms (81.08 to 184.39) and 3.44 s through report verification (3.12 to 9.20).

Each fleet round starts a fresh file-backed SQLite database, enrolls 1,000 or 10,000 simulated agents, sends heartbeats over loopback and submits 50 synthetic captures with 100 distributions each. Four consumers drain jobs. The client checks each report digest and inventory size. This burst excludes external network latency, sustained ingestion and multi-host database contention. Size a deployment with representative traffic and retention.

The core benchmark expands a small CPython core by adding a sparse load segment and moving the note segment to the end. After warmup, alternating sizes recovered the same 14 library names as the original in every trial. This tests large offsets and mapping metadata. Omit `--scan` for just this check.

With `--scan`, the harness also plants a distinct library path 1 MiB before the end of each file. It checks that mapping recovery alone still returns the original list, then runs `--scan-memory` and requires the original libraries and the new path. One timed scan per size took 801.24 seconds for 32 GiB and 2,160.34 seconds for 64 GiB under changing host load. These are single observations on sparse, mostly zero-filled files. They do not measure acquisition, dense production memory or sustained disk throughput.

## Operational drills

Use a fresh disposable PostgreSQL database. Install the control plane with PostgreSQL support. Set `SENTINEL_BENCH_DATABASE` to a protected PostgreSQL connection URL ending in `/sentinel_soak`. Never point these drills at a shared database. Run from the repository root with assertions enabled.

```sh
python sentinel-validation/postgres_soak.py --agents 1000 --clients 8 --seconds 1800 --period 20
python sentinel-validation/service_overhead.py --seconds 180 --pairs 3
python sentinel-validation/upgrade_drill.py
```

- The soak measures store heartbeat latency across eight clients. Every round retries one identical capture and checks one completed report. The first round forces an expired worker lease. Check that heartbeats equal agents times completed rounds. This excludes HTTP, TLS and collector overhead.
- Exercise recovery separately. Dump the finished database with `pg_dump -Fc`, restore into an empty isolated database with `pg_restore --exit-on-error`, and reopen it with the same control plane version. Compare the agent count and the number of reports owned by `bench` with the final counters. Read every recovered report and verify the first inventory item is `demo`. Keep the original database until verification succeeds.
- The Node service drill requires psutil and Node.js. It alternates run order, checks each HTTP response at a target of 20 requests per second and verifies the fixture package and PID in the captures. Compare process CPU seconds, median resident bytes and client p95 latency across repeated pairs. Keep the host idle for capacity planning.
- The upgrade drill needs uv and the local agent. It checks installation, verification, rollback and rejection of corrupted content. Also exercise your supervisor restart procedure on a canary before wider rollout.

These drills cover bounded workloads. Repeat for your own collection interval, application size, storage and retention settings.
