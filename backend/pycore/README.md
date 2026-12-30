# Recover CPython module names from a saved Linux core

Use this reader when you need to answer **which Python imports were still registered when the process stopped**. It can recover a pure Python import that has no corresponding mapped file. See [how module recovery works](../../docs/cpython-module-walking.md) for the difference.

## Prepare the inputs

Keep the core private. It can contain credentials, customer data and application state. Use an isolated analysis environment with GDB, the exact CPython executable that produced the core, matching symbols and CPython’s GDB helpers. A debugger package for a different build can produce misleading results.

## Read the import list

Run from the repository root. Replace both paths with those for your capture.

```sh
python3 backend/pycore/cli.py --core core.1234 --python /usr/bin/python3-dbg
python3 backend/pycore/cli.py --core core.1234 --python /usr/bin/python3-dbg --format agent > modules.json
```

The first command prints a count and names. The second writes a JSON array of top-level names. To correlate versions, supply a separate distribution-to-version map from the target.

```sh
sentinel-orchestrate --snapshot modules.json --inventory versions.json --json
```

The [agent scanner](../agent/README.md) requires a complete workload snapshot. Passing `modules.json` alone loses package ownership, version and target identity.

## Compare with a known import set

For a controlled fixture, save the sorted unique top-level names from the target’s `sys.modules` as a JSON array just before capture. Use that file as `truth.json`.

```sh
python3 backend/pycore/cli.py --core core.1234 --python /usr/bin/python3-dbg --validate truth.json
```

Look for `missing=0 extra=0`. If they differ, check the capture time, late imports, subinterpreters and the executable build. If GDB cannot find `_PyRuntime`, check the symbols. Use [file mappings](../memory-parser/README.md) only for questions those mappings can answer.
