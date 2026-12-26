# orchestrator — the integration layer

Ties the components into one verdict per vulnerability:

```
loaded?        agent.recover / memory-parser   (what's in memory)
  ->
vulnerable?    agent.vulns  (CVE feed, version match)
  ->
reachable?     sentinel_reach  (is the vulnerable FUNCTION actually called?)
  ->
runtime risk   agent.vulns.risk_score  (reachability feeds the score)
```

A critical CVE on a loaded package whose vulnerable function is **not reachable**
scores *below* a lesser CVE that is loaded **and** reachable. That re-ranking is
the platform's reason to exist.

## Install

Sibling packages, not on PyPI — install all three editable:

```bash
pip install -e ../agent -e ../reachability -e .
```

## Use

```bash
sentinel-orchestrate --source ./app                    # scan THIS interpreter
sentinel-orchestrate --source ./app --snapshot t.json  # a captured process
sentinel-orchestrate --source ./app --core core.1234 --core-python python3.10-dbg
sentinel-orchestrate --source ./app --executed executed.json   # runtime evidence
sentinel-orchestrate --source ./app --json
```

`--executed` takes a `sentinel-trace` output (functions actually observed
running). A runtime-observed vulnerable function is treated as definitively
reachable, overriding the static verdict — this closes the dynamic-dispatch gap.

`--source` is the app tree analyzed for reachability. For `--core`, the loaded
module set is the **union** of two recovery sources:

- Rust [`memory-parser`](../memory-parser) (`--mp-bin`) — file-backed mappings.
- [`pycore`](../pycore) (`--core-python <python-that-made-the-core>`) — the
  interpreter's in-memory `sys.modules`, catching modules with no file mapping.

Either may be absent — a missing tool warns and is skipped; at least one must
produce results. Verified on a real core: pycore alone recovered 105 loaded
modules through this path.

## Example

Same CVE, same loaded package `pyyaml` 5.3:

| app behavior | loaded | reachable | risk |
|--------------|:------:|:---------:|:----:|
| calls `yaml.load` | yes | yes | 100.0 |
| loads yaml, never calls `yaml.load` | yes | no | 69.4 |

## Tests

```bash
pytest -q   # 3 tests: reachable high, unreachable deprioritized, no-source = unknown
```

## Known limits

- Reachability's `reachable=False` means "no static path found," not proof of
  safety (see [`../reachability`](../reachability) dynamic-dispatch limits).
  When unsure, the risk score only deprioritizes — it never hides a finding.
- The `--core` path uses the memory-parser binary (build it, put on PATH or
  pass `--mp-bin`) and/or pycore (`--core-python`, needs gdb + python3-dbg).
- Vuln `functions` come from the feed; the sample feed's symbols are
  illustrative. Real use needs a feed that maps each CVE to its vulnerable
  functions.
