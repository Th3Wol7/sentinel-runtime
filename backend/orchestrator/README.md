# Prioritize findings from a target capture

**Which version matches deserve investigation first?** `sentinel-orchestrate` combines the target inventory, recovered module names, advisory rules and optional call evidence. Its JSON output is a findings array. Use [`sentinel analyze`](../../README.md#verify-and-share-a-runtime-sbom) when you also need every component without a CVE, the runtime graph and a replayable SBOM.

## Start with a known result

Install the [analysis tools](../../docs/user-guide.md#install-the-analysis-tools) and generate the [validation capture](../../sentinel-validation/README.md). From the repository root, run both commands.

```sh
sentinel-orchestrate --snapshot validation-run/workload.json
sentinel-orchestrate --snapshot validation-run/workload.json --json > findings.json
```

The example produces `CVE-2020-14343` for `pyyaml` with risk 100. Inspect the evidence for `yaml.load`. The fixture uses harmless code and synthetic version metadata. The score demonstrates how evidence changes priority.

## Match each input to the target

| Input | When it helps | What to supply |
| --- | --- | --- |
| `--snapshot` | A cooperative capture exists | The workload JSON with its versions, imports and identity |
| `--inventory` | Only a module list or core is available | A JSON object mapping distribution names to version strings from the same environment, such as `{"pyyaml":"5.3"}` |
| `--source` | You want to check possible paths | The application tree at the revision that produced the capture |
| `--executed` | A separate trace covers the same workload | A JSON array of qualified function names. This replaces the snapshot’s call list. |
| `--context` | You have host evidence | The matching host context JSON. Use `--no-context` to omit context. |
| `--feed` | You have local advisory definitions | Rules with the affected versions and any known vulnerable symbols. The default feed is a sample. |

A missing inventory cannot be repaired with versions from the analysis machine. An empty array means this invocation returned no findings. It gives no count of unchecked packages.

## Work from a saved core

```sh
sentinel-orchestrate --snapshot modules.json --inventory versions.json --source ./app --json
sentinel-orchestrate --core core.1234 --inventory versions.json --core-python /usr/bin/python3-dbg --pycore backend/pycore/cli.py --json
```

The core path combines file mappings from [the Rust parser](../memory-parser/README.md) with interpreter imports from [pycore](../pycore/README.md) when available. Set `--mp-bin` if the parser is outside PATH. Inspect warnings if one source fails. At least one recovery source must work.

## Read the result

Check the version, load state and evidence path before the score. A traced symbol supports execution. A [static path](../reachability/README.md) supports an inference. Unknown reachability means there was insufficient evidence. Neither a high score nor a public exploit proves compromise.

Pass `findings.json` to [reporting](../reporting/README.md) or the [findings graph](../graph-engine/README.md). Separate Python modules `forensics.py` and `assess.py` handle memory and timeline evidence. The command above does not run a full-system investigation.

Run `python -m pytest -q backend/orchestrator` to check ranking and evidence handling.
