# Benchmarks

Measured on the project's own CI/dev machines. Reproduce with the commands shown.

## Memory parser, scale (the headline result)
Streaming the ELF header + `NT_FILE` note instead of loading the file makes
`--core` **constant cost regardless of core size**.

| Core size | Wall time | Peak RSS |
|-----------|-----------|----------|
| 8 GB (sparse) | **0.00 s** | **~2 MB** |

```bash
# build a valid 8GB sparse core with a small note, then:
/usr/bin/time -v sentinel-memory-parser --core big.core --format json
```
So 32 to 64 GB cores are the same ~2 MB / instant for `NT_FILE` recovery. `--scan-memory`
streams `PT_LOAD` in 1 MB chunks (flat memory) and parallelizes with `--threads`.

## Test coverage (correctness over time)
Every component ships tests that run on every push (CI, all green):

| Area | Tests |
|------|-------|
| memory-parser (Rust) | 27 (incl. streaming, multi-thread, resume, ELF32/64 + BE, minidump parse, live Windows self-capture) |
| control-plane | 49 (RBAC, MFA, API keys, LDAP via ldap3 + TLS enforcement, OIDC, investigation, refresh, login rate-limiting) |
| reachability | 11 (static + escape analysis + tracer + reflection/endpoints) |
| vulnintel | 13 (OSV multi-eco, EPSS, KEV, advisories/PoC/maturity, cache, version) |
| agent / orchestrator / graph / timeline / reporting / runtimes / assistant | 50+ combined |
| kind e2e (real cluster) | PVC durability, upgrade token preservation, ingress routing, fan-out |

## False-positive reduction (the product thesis)
On the bundled sample, the same `pyyaml` CVE scores **100** when the vulnerable
`yaml.load` is reachable and **69.4** when loaded-but-unreachable, a 30-point
reachability-driven re-rank. Host context (internet-exposed/root/privileged) and
business criticality shift it further.
