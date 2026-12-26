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
sentinel-memory-parser 1234 --format json
```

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

- Linux `/proc` + maps-format only; core-dump and Windows/macOS acquisition not
  built yet. On non-Linux, pass a saved maps file with `--maps`.
- Recovers *file-backed* mappings. Purely in-memory / anonymous-mapped code
  (some JITs, packed binaries) needs real memory-region scanning — future work.
- Minimal hand-rolled JSON output (no serde dependency); fine for string lists.
