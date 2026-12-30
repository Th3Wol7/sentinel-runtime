# Match a component to an advisory

**Does a known advisory cover this package version?** The standalone matcher needs a package name, version and ecosystem. It does not inspect a running process. A match is a reason to check the version and runtime evidence.

## Try the offline boundary

Install the [analysis tools](../../docs/user-guide.md#install-the-analysis-tools). Save this synthetic component list as `example-components.json`.

```json
[{"name":"demo","version":"1.0","ecosystem":"PyPI"}]
```

Save the following rule as `example-feed.json`. This is the standalone matcher’s format.

```json
{"PyPI":{"demo":[{"id":"EXAMPLE-1","fixed":"2.0","severity":"HIGH"}]}}
```

```sh
sentinel-vulnintel -i example-components.json --feed example-feed.json --json
```

Version `1.0` yields `EXAMPLE-1`. Change the component to `2.0` and repeat. The result is empty because the fixed boundary is exclusive. A rule without `fixed` matches every version of that name in the ecosystem. The comparator handles numeric segments and simple prereleases. Consult the publisher for distribution backports and complex release ordering.

## Check a real list online

Review the [component list](../runtimes/README.md) before sending it. The CLI reads a filename. Put `--format` before the runtime subcommand.

```sh
sentinel-runtimes --format json node frontend/package-lock.json > components.json
sentinel-vulnintel -i components.json --online --epss --kev --json > matches.json
```

- `--online` sends names, ecosystems and versions to OSV. For Maven use the full `group:artifact` coordinate. OSV identifiers can differ from CVE IDs.
- `--epss` queries FIRST for exploitation probabilities. `--kev` downloads the CISA Known Exploited Vulnerabilities catalog. Both require network access.
- The CLI ranks known exploitation first, then public proof-of-concept references, then other matches. Within each group it sorts by EPSS. Missing enrichment can appear as zero or false. Check which options ran before interpreting those values.

Use either `--feed` or `--online`. Without a source, the standalone matcher has no rules to apply. For synchronized intelligence with replay, use [the control plane workflow](../../docs/production.md#synchronize-vulnerability-intelligence-first).

Run `python -m pytest -q backend/vulnintel` to check correlation and enrichment.
