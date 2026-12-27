# CPython module-table walking — plan & status

Goal: recover the modules a CPython process actually had loaded (`sys.modules`)
from a **core dump**, including in-memory-only modules that leave no file-backed
mapping in `NT_FILE` and no path string for `--scan-memory` to carve.

> **Status: Approach A is implemented in [`../pycore/`](../backend/pycore/) and
> CI-validated.** On Ubuntu 22.04 / CPython 3.10.12 it recovered 97/97 of a
> process's own `sys.modules` from its core (zero missing). Approach B (pure
> Rust) remains optional future work.

## Approach A (implemented): drive `gdb` + CPython's `libpython.py`

CPython ships `Tools/gdb/libpython.py`, installed as the gdb autoload script in
`python3-dbg`. Loaded against a core dump with matching debug symbols, gdb can
introspect live Python state — including `sys.modules` — using the *correct*
struct offsets for that exact build. We wrap gdb in batch mode, parse its
output, and emit the same `--format agent` module list the rest of the pipeline
consumes. No hand-coded offsets, works across 3.8–3.13.

Rough shape:
```
gdb -batch -nx \
    -ex "py import sys" \
    -ex "py <walk PyInterpreterState.modules, print keys>" \
    <python-binary> <core-file>
```

### What I need you to provide (WSL)

1. The WSL distro and its Python: run `python3 --version` and tell me the output.
2. Install the toolchain (names vary by distro; Ubuntu/Debian shown):
   ```
   sudo apt-get update
   sudo apt-get install -y gdb python3-dbg python3-dev
   ```
   `python3-dbg` **must match** the Python minor version that produced the core.
3. Generate a known-answer core dump so I can validate against ground truth:
   ```
   python3 - <<'PY' &
   import json, urllib.request, time          # distinctive loaded modules
   open('/tmp/pid','w').write(str(__import__('os').getpid()))
   time.sleep(300)
   PY
   sudo gcore -o /tmp/pycore "$(cat /tmp/pid)"
   ```
   Share the path `/tmp/pycore.<pid>` and the Python binary path
   (`which python3`). Also tell me the exact import list the script used, so I
   can check recovery is complete (no misses, no extras).
4. Confirm I may run `gdb` in WSL from the Bash tool (it needs the core + the
   `-dbg` symbols readable).

With that I can build a `--core-python` mode in the memory-parser (or a small
Python wrapper) and validate it against your known import list.

## Approach B (no gdb): hand-rolled offsets in Rust

Walk `PyInterpreterState.modules` (a dict) directly out of `PT_LOAD` memory:
virtual-address → file-offset translation via each `PT_LOAD`'s
`p_vaddr`/`p_offset`, then pointer-chase `PyDictObject` → entries →
`PyUnicodeObject` keys. The `PT_NOTE` (`NT_PRSTATUS`/`NT_AUXV`) and the ELF
symbol table locate the interpreter state.

This needs per-version struct layouts and is brittle across builds/PGO. I'd only
go here if you want zero gdb dependency. It additionally needs:

- The exact CPython version(s) to support, and whether they're distro builds.
- `python3-dbg` (or a `.debug` file) so I can read true offsets via DWARF rather
  than hardcoding them.
- Optionally allowing an ELF crate (`object`/`goblin`) — though the current
  parser is dependency-free and I'd keep it that way if feasible.

## Recommendation

Start with **Approach A**. It reuses CPython's own, version-correct
introspection, is a fraction of the code, and gives a trustworthy ground-truth
baseline we can later use to validate a Rust implementation if you ever want
Approach B.
