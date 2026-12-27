# memory-parser — Runtime dependency recovery from memory (Rust)

Recovers what a process **actually loaded** by reading its memory map
(`/proc/<pid>/maps`) or a saved maps/dump file — **without injecting** into the
target. This is the memory-forensics counterpart to the agent's `sys.modules`
view: it works on processes you don't control (and, later, on core dumps).

## Build & test

```bash
cargo test            # pure-string parser tests, no /proc needed
cargo build --release
```

## Use

```bash
sentinel-memory-parser                 # scan this process (/proc/self/maps)
sentinel-memory-parser 1234            # scan PID 1234
sentinel-memory-parser --maps dump.txt # a saved /proc/<pid>/maps
sentinel-memory-parser --core core.1234 # an ELF core dump (crash forensics)
sentinel-memory-parser --core core.1234 --scan-memory  # also carve PT_LOAD memory
sentinel-memory-parser 1234 --format json
```

`--scan-memory` additionally carves path-like strings out of `PT_LOAD` segment
contents, surfacing libraries/modules referenced in memory but absent from the
`NT_FILE` note (e.g. `dlopen`'d-then-unlinked, or paths in anonymous mappings).
Heuristic and noisier — off by default.

Core dumps are read via their `NT_FILE` note (the kernel's record of file-backed
mappings), so a crashed process yields the same recovery as a live one — handy
when the process is already gone. Works on a dump captured on any Linux box,
regardless of the host you run the parser on.

## Performance & scale

The `--core` path **streams** the file: it reads only the ELF header, the
program-header table, and the (small) `NT_FILE` note by seeking, so recovery is
constant memory and time regardless of core size. Measured: an **8 GB core
parsed in 0.00 s with ~2 MB peak RSS** — so 32–64 GB cores are the same cost.

```bash
sentinel-memory-parser --core core --scan-memory --threads 8   # parallel PT_LOAD carving
sentinel-memory-parser --core core --format paths > base.txt    # record a baseline
sentinel-memory-parser --core core --baseline base.txt          # incremental: only new mappings
sentinel-memory-parser --core core --scan-memory --resume ck.txt # resumable; restart continues
sentinel-memory-parser --core core --format digest              # integrity fingerprint
sentinel-memory-parser --core core --diff base.txt              # what loaded/unloaded since
```

- `--threads N` — scan `PT_LOAD` segments across N workers (default: CPU count).
- `--baseline FILE` — drop paths already in a previous `--format paths` run.
- `--resume FILE` — checkpoint after each segment; an interrupted scan restarts
  where it stopped. `PT_LOAD` carving streams in 1 MB chunks, so memory stays
  flat even on huge segments.
- `--format digest` — a deterministic (order-independent) fingerprint of the
  loaded set; identical images always hash the same, so drift is a changed hash.
- `--diff SNAPSHOT` — compare against a prior `--format paths` capture and print
  what loaded (`+`) or unloaded (`-`), for detecting runtime change between two
  captures.

## Windows capture (native)

On Windows the parser captures a live process natively via
`dbghelp!MiniDumpWriteDump` (raw FFI, no extra crates), then analyzes the
minidump it writes — so capture and analysis share one format:

```bash
sentinel-memory-parser 1234 --capture-dump proc.dmp   # capture live PID 1234, then analyze
sentinel-memory-parser --dump proc.dmp                # analyze an existing minidump (any OS)
```

`--capture-dump` needs rights to open the target (same user, or Administrator for
another user's / an elevated process). `--dump` is pure byte parsing, so a dump
captured on Windows can be read back on any OS — the Windows analogue of a Linux
core. Recovered DLLs appear under `shared_objects`.

## Pipeline with the agent

`--format agent` emits a JSON array of loaded top-level import names, exactly
what [`../agent`](../agent) consumes:

```bash
sentinel-memory-parser 1234 --format agent > target.json
cd ../agent && python -m sentinel_agent.cli scan --snapshot target.json
```

Now you can recover loaded deps from a live process **and** correlate CVEs
against them in two commands.

## What it recovers

- `python_top_level` — import names whose package files are mapped (loaded).
- `shared_objects` — native `*.so` / `*.dll` libraries mapped in.
- `distributions` — package names from `*.dist-info` / `*.egg-info` (installed).

## Known limits (shortcuts)

- Live acquisition: `/proc` on Linux, native `MiniDumpWriteDump` on Windows.
  macOS live capture isn't built — pass a saved maps file or a core/minidump
  instead (offline parsing is cross-platform).
- `--dump` reads the whole minidump into memory. shortcut: fine for normal
  dumps; upgrade to seek-based reads if multi-GB full-memory dumps are routine.
- `NT_FILE` recovers *file-backed* mappings; `--scan-memory` carves path
  strings from `PT_LOAD` memory. Neither reconstructs loaded modules from
  in-memory interpreter structures (e.g. walking CPython's module table) —
  that's deeper RE, future work.
- `--scan-memory` is a string heuristic: it can miss a library whose path never
  appears as text in memory, and surface a path that was only referenced, not
  loaded. Treat its extra hits as leads, not proof.
- Minimal hand-rolled JSON output (no serde dependency); fine for string lists.

## Tested

`cargo test` (27 unit tests: maps, recovery, core NT_FILE round-trip across all
four ELF class × endianness combos, PT_LOAD carving, malformed/overflow safety,
streaming file parser, multi-threaded scan, resumable checkpoint, incremental
baseline, minidump parse + overflow safety) plus CI steps that generate a
**real** Linux kernel core with `gcore` (confirms `libc` recovery) and, on a
Windows runner, capture a **real** live minidump of the test process via
`MiniDumpWriteDump` and confirm `ntdll.dll` is recovered.
