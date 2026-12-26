# benchmarks (design)

Not built yet. Measures what the platform claims:

- False-positive reduction: static SBOM CVE count vs runtime-loaded CVE count
- Dependency recovery: hidden/dynamic imports found vs `pip freeze`
- Parser throughput (MB/s) on real core dumps

Seed metric from the agent today: installed-vs-loaded ratio per workload.
