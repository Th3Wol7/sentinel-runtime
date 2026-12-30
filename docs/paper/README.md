# Research question and evidence

**Does observing a workload change which dependencies a reviewer would investigate first?**

Compare two request paths in one environment. A static inventory gives you the installed baseline. Runtime capture adds which modules loaded, where ownership could be established and which calls the collector observed.

1. Read the [web workload comparison](../benchmarks.md#web-workloads) for the per-request counts and the baseline.
2. Inspect [the workload](../../sentinel-validation/web_workload.py) to see which action each handler performs.
3. Reproduce the [known advisory example](../../sentinel-validation/README.md) to examine a call, a score and their supporting evidence.
4. Read the [evidence model](../architecture.md) before drawing conclusions about risk.

The web comparison measures activity during two requests. It cannot establish how many production alerts are false positives. That question needs independent labels for each vulnerability, configuration and exercised path. This directory is a research outline. The benchmark guide contains the measurements.
