# Benchmarks

Measured on the project's own CI/dev machines. Reproduce with the commands shown.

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
