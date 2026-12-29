# Benchmarks

Measured on the project's own CI/dev machines. Reproduce with the commands shown.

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
