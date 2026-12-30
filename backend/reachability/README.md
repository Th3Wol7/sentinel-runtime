# Check a Python call path

**Can the supplied source lead to a particular function?** `sentinel-reach` parses Python source, builds a graph of calls and searches it from the selected entry points. It reads the files without running the application.

## Try two targets

After [installing the tools](../../docs/user-guide.md#install-the-analysis-tools), create a directory named `example-app`. Save these two lines in `example-app/main.py` as a source fixture. You only need to analyze the file.

```python
import yaml
yaml.load("example")
```

Run the command from the parent directory.

```sh
sentinel-reach example-app --target yaml.load --target pickle.loads --json
```

| Target | Result | Explanation |
| --- | --- | --- |
| `yaml.load` | `reachable: true` | The `via` path goes from `main:<module>` to `yaml.load`. The source contains that call. |
| `pickle.loads` | `reachable: false` | The search found no path to this symbol in the supplied source. |

## Narrow the question

By default, the search starts at each module’s top level. Use `--entry` with a qualified name to test a specific root. Omit `--target` to list library calls. Include relevant dependency source if the call crosses into another package.

A callback passed as a value can become reachable even if this run never invokes it. Dynamic attribute lookup, rebinding, wildcard imports and runtime method selection can hide real paths. A static miss cannot clear an advisory.

## Check what actually ran

[Trace a representative run](../../README.md#check-your-python-application) and inspect `observed_calls`. An import, a package-level execution flag and an exact function call answer three different questions. If the call is absent, check thread coverage, alternate entry points and the advisory’s symbol list.

The standalone `sentinel-trace` command records names for the [orchestrator](../orchestrator/README.md). Use it only on a trusted workload. The trace executes application code.

Run `python -m pytest -q backend/reachability` to check static paths, callbacks and trace handling.
