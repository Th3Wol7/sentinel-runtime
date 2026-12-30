# How Sentinel recovers Python imports from a core

**Why can a Python module be missing from a memory map even when the application imported it?** A file mapping records a region backed by a file. Python can read a source file, create objects and close the file. The module can remain in `sys.modules` long after the file disappears from the map.

## Two observations from the same process

| Question | Source | Example |
| --- | --- | --- |
| Which files backed memory regions? | ELF `NT_FILE` notes read by the [Rust parser](../backend/memory-parser/README.md) | A native extension’s shared object |
| Which import names did the interpreter retain? | CPython’s module dictionary read by [pycore](../backend/pycore/README.md) | An import such as `urllib.request` contributes `urllib` |
| Which distribution and version supplied an import? | Package ownership and version metadata from the target | An import named `yaml` may belong to `PyYAML` |

The first two sources can disagree without either being wrong. Neither identifies an installed distribution version by itself.

## How the reader works

1. [The CLI](../backend/pycore/cli.py) starts GDB with the supplied executable and saved core. The executable and debug symbols must describe that build.
2. [The extraction script](../backend/pycore/gdb_extract.py) looks up `_PyRuntime` and follows the interpreter list from `interpreters.head`.
3. For each interpreter it reads the module dictionary using the available structure layout. CPython’s GDB helpers decode the keys.
4. The reader keeps the text before the first dot, combines names across interpreters, removes duplicates and sorts the result.

For example, `email.message` and `email.parser` contribute one name, `email`. The result loses the distinction between those submodules and between interpreters. It also omits imports removed before the snapshot. A dictionary entry gives no call count or execution timestamp.

## How to check the result

Use the [comparison procedure](../backend/pycore/README.md#compare-with-a-known-import-set) against a separate record from the target. The [CI workflow](../.github/workflows/ci.yml) generates an import set, captures a core and checks for both missing and extra names. Passing that fixture supports the tested interpreter layout. Repeat the comparison for a different interpreter build before relying on it.
