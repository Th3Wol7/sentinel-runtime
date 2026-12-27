# agent — Runtime Dependency Recovery (Python)

The one working component today. Recovers what a Python process **actually
loaded** (not just what `pip` installed) and correlates it against a CVE feed
with a runtime-aware risk score.

## Install

```bash
pip install -e ".[dev]"   # or just run with `python -m sentinel_agent.cli`
```

## Commands

```bash
sentinel-agent scan                      # scan this interpreter (offline feed)
sentinel-agent scan --snapshot t.json    # scan a captured target process
sentinel-agent scan --online             # correlate via OSV.dev
sentinel-agent scan --json               # machine-readable
sentinel-agent snapshot > t.json         # capture loaded modules (run in target)
```

## How it works

- `recover.py` — `installed_distributions()` (static SBOM) vs `classify()` which
  marks each distribution **LOADED / NOT_LOADED** from live `sys.modules` or a
  snapshot. Pure functions, so they're unit-tested without a live interpreter.
- `vulns.py` — offline feed match (`data/vulns.sample.json`) or OSV.dev, plus
  `risk_score()` = severity + loaded + EPSS + KEV.
- `cli.py` — wires the real environment in.

## Tests

```bash
pytest -q   # 4 offline tests, no network
```

## Known limits (shortcuts)

- Version matching is numeric-dotted only (`vulns._version_tuple`); swap in
  `packaging` when the feed needs epochs/pre-releases.
- Classification is Loaded vs Not-Loaded. Executed / Never-Executed / Injected
  need the memory parser + reachability engine (not built yet).
