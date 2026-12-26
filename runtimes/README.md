# runtimes — multi-runtime dependency discovery

Recovers third-party dependencies from non-Python runtimes, each from its most
authoritative source. Stdlib only.

| Runtime | Source | Notes |
|---------|--------|-------|
| **Go** | `.go.buildinfo` embedded in the binary | the real set — Go links statically |
| **Java** | classpath (process cmdline) + mapped `.jar` files | version parsed from the JAR name |
| **.NET** | `*.deps.json` | the runtime's own dependency manifest |
| **Node** | `package-lock.json` (v1/v2/v3) | full installed module tree |

## Use

```bash
sentinel-runtimes go   ./app-binary
sentinel-runtimes java --cmdline /proc/1234/cmdline --maps maps.txt
sentinel-runtimes dotnet ./App.deps.json
sentinel-runtimes node  ./package-lock.json
#   ... --format json | --format agent
```

The Python [`agent`](../agent) covers CPython and the Rust
[`memory-parser`](../memory-parser) covers native shared objects; this fills in
the JVM, Go, .NET, and Node ecosystems.

## Tests

```bash
pytest -q   # 6: Go buildinfo (text + carved from binary), Java classpath + JAR
            # version parsing, .NET deps.json, Node lockfile v1 and v3
```

## Known limits

- Reports the dependency *inventory* per ecosystem. Cross-ecosystem CVE
  correlation (Go vuln DB, Maven/OSS Index, NuGet, npm advisories) is a
  Vulnerability-Intelligence extension — the current feed is PyPI-only.
- Java/Node recover what's installed/on the classpath; narrowing to what's
  actually *loaded* at runtime (as the CPython agent does) needs per-runtime
  instrumentation (JVMTI, `require` cache) — future work.
