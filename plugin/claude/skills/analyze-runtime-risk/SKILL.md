---
name: analyze-runtime-risk
description: >-
  Assess a workload's software supply-chain risk with Sentinel Runtime — rank
  vulnerabilities by what actually loaded into memory, what is reachable, and
  what is exploitable, then render a report. Use when asked to analyze runtime
  vulnerability risk, recover a runtime SBOM, or triage CVEs by real
  exploitability. Drives the local CLIs directly — no server or extra package.
---

# Analyze runtime risk with Sentinel Runtime

Sentinel Runtime ranks a workload's vulnerabilities by **runtime** risk
(loaded · reachable · exploitable), not just installed-and-severity. This skill
drives its command-line tools directly.

## Prerequisites (once)

The analysis CLIs must be on PATH:

```bash
pip install ./backend/agent ./backend/reachability \
            ./backend/orchestrator ./backend/reporting
```

Raw core/minidump parsing also needs the Rust binary:
`cargo build --release --manifest-path backend/memory-parser/Cargo.toml`
(analyzing an app source tree or a module snapshot works without it).

## Analyze a workload

Pick the input you have and produce findings JSON:

```bash
# an app source tree (enables reachability analysis)
sentinel-orchestrate --source ./app --json > findings.json

# a captured list of the target's loaded modules
sentinel-orchestrate --source ./app --snapshot modules.json --json > findings.json

# an ELF core dump (add --core-python <python-bin> for CPython sys.modules)
sentinel-orchestrate --source ./app --core core.1234 --json > findings.json
```

Each finding has `risk` (0–100), `loaded`, `reachable`, `cve`, `distribution`,
`version`, and `evidence`.

## Render a report

```bash
sentinel-report -i findings.json --type executive --format md
# --type: executive | technical | incident   --format: md | html | csv | pdf
```

## Interpreting results

- **loaded** — resident in the process's memory = real attack surface.
- **reachable** — a path exists from an entry point to the vulnerable code.
- Triage highest `risk` first; `reachable: true` and known-exploited findings
  outrank a higher raw CVSS that is neither loaded nor reachable. That
  re-ranking is the point of the tool.
