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
sentinel-memory-parser 1234 --format json
```

Core dumps are read via their `NT_FILE` note (the kernel's record of file-backed
mappings), so a crashed process yields the same recovery as a live one — handy
when the process is already gone. Works on a dump captured on any Linux box,
regardless of the host you run the parser on.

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
- `shared_objects` — native `*.so` libraries mapped in.
- `distributions` — package names from `*.dist-info` / `*.egg-info` (installed).

## Known limits (shortcuts)

- Reads live processes via `/proc` (Linux) and ELF core dumps via their
  `NT_FILE` note (any OS can parse a Linux dump). Live Windows/macOS acquisition
  isn't built; pass a saved maps file or a core dump instead.
- Recovers *file-backed* mappings. Purely in-memory / anonymous-mapped code
  (some JITs, packed binaries) needs scanning of `PT_LOAD` segment contents —
  future work; today only the `NT_FILE` note is read.
- Minimal hand-rolled JSON output (no serde dependency); fine for string lists.
