# Benchmarks

Measured on the project's own CI/dev machines. Reproduce with the commands shown.

## Memory parser, scale (the headline result)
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

## Runtime inventory

In a clean checkout, before an editable install adds package metadata, run the following. Omit the Syft path to skip the static inventory comparison.

~~~sh
python -S sentinel-validation/inventory_benchmark.py /path/to/syft
~~~

Engine 2.1 recovered all nine synthetic distributions and versions. Syft 1.58.0 returned the same package set on Windows. Six packages were resident at snapshot time, with six true positives, three true negatives and no errors. A seventh package ran code and left the module cache. The import-only control executed its module initializer without calling the test function. The unowned module remained visible independently of the nine distributions.

These are median wall times in milliseconds over seven warm runs. The fixture adds metadata-only distributions after the nine-package check. Capture includes installed metadata lookup. Offline analysis includes JSON parsing, inventory, matching, scoring and graph construction. It excludes HTTP, storage and CycloneDX serialization.

| Distributions | Windows capture | Windows analysis | Linux capture | Linux analysis |
|---:|---:|---:|---:|---:|
| 9 | 5.13 | 0.79 | 3.18 | 1.50 |
| 109 | 57.64 | 2.19 | 17.75 | 2.91 |
| 1,009 | 524.74 | 13.81 | 151.20 | 13.52 |

Windows used Python 3.12.0 and Linux used Python 3.10.12 under WSL on the same machine during local builds. Treat the timings as local observations. Filesystem, Python version and concurrent load vary.

## Investigation validation

Install the [validation dependencies](../sentinel-validation/README.md) and run `python sentinel-validation/evaluate.py` from the checkout. The [results](../sentinel-validation/benchmark-results/results.json) compare exact advisory identifiers to fixture expectations and record missing and unexpected IDs. A fresh application process supplies the Python observation. Java and container cases use deterministic metadata. The KEV check reuses the Java record. The patched control expects an empty findings list and a versioned component in both the inventory and validated CycloneDX export.

Record source revision, Python version, OS and dependency versions with each independent run. Compare hashes only for replays of the same capture. A new process produces a fresh identity and time. Measure wall time, peak memory, parser bytes read and concurrent request latency separately. No fixture result estimates population-wide false positives, incident risk or throughput.
