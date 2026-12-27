# vulnintel — multi-ecosystem vulnerability intelligence

Correlates dependencies **across ecosystems** with CVEs (OSV.dev) and enriches
them with **live EPSS** (FIRST) and the **CISA KEV** catalog. Stdlib only.

One API covers them all — the dependencies the [`runtimes`](../runtimes)
component recovers (Go, Java→Maven, .NET→NuGet, Node→npm) plus Python (PyPI).

## Use

```bash
sentinel-runtimes node ./package-lock.json --format json > comps.json
sentinel-vulnintel -i comps.json --online --epss --kev --json
# or offline:  sentinel-vulnintel -i comps.json --feed feed.json
```

`-i` is a JSON list of `{name, version, ecosystem}`. Output: one row per CVE with
`severity`, live `epss`, and a `kev` flag — sorted KEV-and-EPSS first.

| Source | What |
|--------|------|
| OSV.dev | CVE correlation for every ecosystem (`osv.query` / `match_offline`) |
| FIRST EPSS | probability of exploitation in the next 30 days (`epss.fetch`) |
| CISA KEV | CVEs confirmed exploited in the wild (`kev.fetch`) |
| OSV references | vendor/security advisory links and public-PoC detection (`advisories`) |

Each row also carries `advisories` (advisory URLs), `advisory_sources` (those
links labelled by feed — Red Hat, Debian, Ubuntu, SUSE, Oracle, Gentoo, Arch,
NVD, MITRE, GitHub, CISA, CERT/CC, Snyk — recovered by host even when OSV leaves
the reference untyped), `poc` (a public exploit was found), and `maturity`
(`active` = KEV, `poc` = public exploit, `theoretical`), and rows are ranked by
maturity then EPSS.

These feed the agent's runtime risk score (EPSS, KEV).

## Tests

```bash
pytest -q   # 7: offline match per ecosystem, OSV/EPSS/KEV parsing, enrichment,
            # and live OSV/EPSS/KEV fetches against mock servers
```

## Known limits

- Version comparison is numeric-dotted (handles PyPI/Go/npm/NuGet); per-ecosystem
  ordering (full semver, Maven) is future work.
- Java→Maven needs the full `group:artifact` coordinate; a JAR filename only
  gives the artifact, so Maven correlation is best-effort.
- OSV severity is a CVSS vector; we take `database_specific.severity` when
  present, else a conservative default.
