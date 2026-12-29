# Runtime vulnerability prioritization

The orchestrator matches a target workload's package versions against advisory rules. It uses load evidence, optional source paths and recorded function calls to rank matches. A static path suggests reachability. Only a recorded call supports execution.

## Install

From this directory, install the sibling packages in a tools environment.

```sh
pip install -e ../agent -e ../reachability -e ../vulnintel -e .
```

## Analyze a target

Create [a workload snapshot](../../sentinel-validation/README.md) in the target process. Choose one target artifact. For a module list or core dump, supply the target's distribution-to-version JSON map with `--inventory`. Source alone cannot identify the target.

```sh
sentinel-orchestrate --snapshot workload.json --source ./app --json
sentinel-orchestrate --snapshot modules.json --inventory versions.json --source ./app --json
sentinel-orchestrate --core core.1234 --inventory versions.json --core-python python3.10-dbg --json
```

Use `--executed executed.json` only for a list of function names traced in the same workload. It replaces the snapshot's execution list.

`--source` is the app tree analyzed for reachability. For `--core`, the loaded
module set is the **union** of two recovery sources:

- Rust [`memory-parser`](../memory-parser) (`--mp-bin`): file-backed mappings.
- [`pycore`](../pycore) (`--core-python <python-that-made-the-core>`): the
  interpreter's in-memory `sys.modules`, catching modules with no file mapping.

Either may be absent; a missing tool warns and is skipped, and at least one must
produce results. Verified on a real core: pycore alone recovered 105 loaded
modules through this path.

## Compromise assessment

Two modules turn forensic signals into a breach verdict, separate from the
vulnerability pipeline:

- `forensics.py` normalizes memory-parser output and Volatility 3 plugin output
  (malfind, ldrmodules) into one evidence schema. `run_volatility` returns None
  when Volatility is not installed, so a process capture still works without it.
- `assess.py` fuses that evidence with the findings, host context, and timeline
  into `{verdict, confidence, score, chain, caveats}`. The chain ties the entry
  point (a reachable, known-exploited library on an exposed host) to the in-memory
  artifacts and the timeline. It is never a confident "clean": absence of evidence
  is reported as such, and "compromised" requires a high-confidence memory artifact.

## Example

Same CVE, same loaded package `pyyaml` 5.3:

| app behavior | loaded | reachable | risk |
|--------------|:------:|:---------:|:----:|
| calls `yaml.load` | yes | yes | 100.0 |
| loads yaml, never calls `yaml.load` | yes | no | 69.4 |

## Tests

```bash
pytest -q   # 16 tests: reachability re-ranking, evidence normalization, verdict fusion
```

## Known limits

- Reachability's `reachable=False` means "no static path found," not proof of
  safety (see [`../reachability`](../reachability) dynamic-dispatch limits).
  When unsure, the risk score only deprioritizes; it never hides a finding.
- The `--core` path uses the memory-parser binary (build it, put it on PATH or
  pass `--mp-bin`) and/or pycore (`--core-python`, needs gdb and python3-dbg).
- Volatility 3 is wrapped, not bundled; full-system analysis needs it installed.
- Vuln `functions` come from the feed; the sample feed's symbols are
  illustrative. Real use needs a feed that maps each CVE to its vulnerable
  functions.
