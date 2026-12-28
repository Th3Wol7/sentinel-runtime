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

## Investigation validation

Run `python sentinel-validation/evaluate.py` from the checkout. The [results](../sentinel-validation/benchmark-results/results.json) compare exact advisory identifiers to fixture expectations and record missing and unexpected IDs. A fresh application process supplies the Python observation. Java and container cases use deterministic metadata. The KEV check reuses the Java record. The patched control expects an empty list.

Record source revision, Python version, OS and dependency versions with each independent run. Compare hashes only for replays of the same capture. A new process produces a fresh identity and time. Measure wall time, peak memory, parser bytes read and concurrent request latency separately. No fixture result estimates population-wide false positives, incident risk or throughput.
