# agent: Runtime Dependency Recovery (Python)

Recovers what a Python process **actually
loaded** (not just what `pip` installed) and correlates it against a CVE feed
with a runtime-aware risk score.

## Install

```bash
pip install -e ".[dev]"   # or just run with `python -m sentinel_agent.cli`
```

## Commands

Create the workload snapshot inside the application using [the evidence workflow](../../sentinel-validation/README.md).

```bash
sentinel-agent scan --snapshot t.json    # scan a captured target process
sentinel-agent scan --snapshot t.json --online             # correlate via OSV.dev
sentinel-agent scan --snapshot t.json --json               # machine-readable
sentinel-agent snapshot                  # diagnostic module list only, no inventory
```

## How it works

- `recover.py`, `installed_distributions()` (static SBOM) vs `classify()` which
  marks each distribution **LOADED / NOT_LOADED** from live `sys.modules` or a
  snapshot. Pure functions, so they're unit-tested without a live interpreter.
- `vulns.py`, offline feed match (`data/vulns.sample.json`) or OSV.dev, plus
  `risk_score()` = severity + loaded + EPSS + KEV.
- `scan` reads versions and module ownership from the target snapshot. A diagnostic module list alone cannot supply this information.

## Tests

```bash
pytest -q
```

## Coverage

The control plane installs `packaging` for PEP 440 comparisons. The standalone agent uses it when available and otherwise accepts numeric releases only. A package missing rules, a missing version, a local vendor build or an unsupported version remains unchecked. The agent records this in `unchecked_reason`.

The cooperative Python collector records module residency and, when passed a callable, profiles its execution on the current thread. The fleet relay keeps the original acquisition time and workload instance on re-upload. Heartbeat time only describes agent connectivity.
