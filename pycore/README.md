# pycore — CPython module-table recovery from a core dump

Recovers the modules a CPython process actually had loaded (`sys.modules`) by
reading its **interpreter state out of a core dump** — including in-memory-only
modules that leave no file-backed mapping for the Rust [`../memory-parser`](../memory-parser)
to find.

Walks `_PyRuntime → interpreters.head → modules` (a dict), decoding PyObjects
with CPython's own `libpython.py` (shipped in `python3-dbg`). All reads, no
function calls, so it works on a dead core, not just a live process — and the
struct layouts are correct for that exact build, across CPython 3.8–3.13.

## Requirements (Linux)

```bash
sudo apt-get install -y gdb python3-dbg   # python3-dbg must match the core's Python
```

## Use

```bash
# core must come from a Python gdb can symbolize (e.g. the python3-dbg interpreter)
python3 cli.py --core /tmp/core.1234 --python /usr/bin/python3.10-dbg
python3 cli.py --core /tmp/core.1234 --python /usr/bin/python3.10-dbg --format agent
python3 cli.py --core /tmp/core.1234 --python /usr/bin/python3.10-dbg --validate truth.json
```

`--format agent` emits the same JSON module list the rest of the pipeline
consumes:

```bash
python3 cli.py --core core.1234 --python python3.10-dbg --format agent > t.json
cd ../agent && python -m sentinel_agent.cli scan --snapshot t.json
```

## Validated

CI generates a real core dump from `python3-dbg` with a known import set and
asserts recovery is complete (zero missing vs the process's own `sys.modules`).
Locally verified on Ubuntu 22.04 / CPython 3.10.12: 97/97 modules recovered,
plus late imports from the shutdown path — nothing missed.

## Known limits (shortcuts)

- Needs debug symbols for `_PyRuntime` (`python3-dbg`). Without them, use the
  Rust memory-parser's `NT_FILE` / `--scan-memory` instead (file-backed only).
- CPython only. A `--core-python` mode on the memory-parser, and other runtimes
  (JVM/Node/.NET), are future work.
- Reads the first/standard interpreter chain; sub-interpreters are walked via
  `interp.next`, but per-interpreter attribution isn't reported yet.
