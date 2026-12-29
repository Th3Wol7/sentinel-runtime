# memory-parser (Rust)

Reads what a process actually loaded, and what has been tampered with, from a
live process or a saved capture, without injecting into the target. It recovers
the runtime dependency set and runs memory forensics: anomaly detection, IOC and
signature scanning, module integrity checks, and inline-hook detection.

## Build and test

```bash
cargo test                  # 58 tests, no /proc or external tools needed
cargo test --features yara  # 60 tests, adds the yara-x engine
cargo build --release
```

## Sources

```bash
sentinel-memory-parser                   # this process (/proc/self/maps)
sentinel-memory-parser 1234              # PID 1234
sentinel-memory-parser --maps dump.txt   # a saved /proc/<pid>/maps
sentinel-memory-parser --core core.1234  # an ELF core dump
sentinel-memory-parser --dump proc.dmp   # a Windows minidump
sentinel-memory-parser 1234 --format json
```

Core dumps are read via their `NT_FILE` note (the kernel's record of file-backed
mappings), so a crashed process yields the same recovery as a live one, on any
Linux host. Minidumps are pure byte parsing, readable on any OS.

## What it recovers

- `python_top_level`: import names whose package files are mapped (loaded).
- `shared_objects`: native `.so` / `.dll` libraries mapped in.
- `distributions`: package names from `.dist-info` / `.egg-info` (installed).

## Memory forensics

`--format json` also reports `anomalies`, `signature_hits`, and `iocs`. Anomaly
detection flags memory regions that should not exist in a healthy process, from
`/proc` maps, ELF cores, and minidumps:

- `unbacked_exec`: executable memory with no file behind it (injection, hollowing).
- `rwx`: writable and executable memory.
- `floating_header`: a PE/ELF header mapped with no backing file (reflective load).
- `suspicious_backing`: code mapped from a deleted, temp, or memfd path.

A JIT allowlist (Node, .NET, the JVM, Mono, PyPy, Chromium) lowers the confidence
of those signals instead of suppressing them, so a legitimate JIT does not read
as a breach.

### Scanning and integrity

```bash
sentinel-memory-parser --dump proc.dmp                            # anomalies, IOCs, signatures
sentinel-memory-parser --core core --scan-memory                  # stream segments for IOCs/sigs
sentinel-memory-parser --core core --verify-code                  # inline-hook detection
sentinel-memory-parser --core core --known-good sums.txt          # module integrity (SHA-256)
sentinel-memory-parser --core core --known-good sums.txt --strict # also flag unknown modules
sentinel-memory-parser --dump proc.dmp --yara-rules corpus.yar    # yara-x corpus (feature "yara")
```

- `--verify-code`: diff each loaded executable segment against the on-disk file,
  masking relocation sites, and report code changed after load (inline hooks,
  trampolines, hollowing). Works for ELF (core) and PE (minidump).
- `--known-good FILE`: verify backing files against a SHA-256 set (`sha256  path`
  lines, either order). A mismatch is `module_tampering`; `--strict` also reports
  modules absent from the set as `unknown_module`.
- `--module-root DIR`: resolve backing files from a mounted image before the host.
- `--rules FILE`: extra byte-pattern signatures (`name  hexpattern` lines).
- `--yara-rules FILE`: a YARA corpus compiled by yara-x (requires
  `--features yara` and Rust 1.95 or newer). Each scan compiles the supplied
  source and ignores neighboring `.yrc` files.

IOCs are candidate URLs, IPv4 literals, `.onion` hosts, and shell cradles carved
from memory. Signatures match known post-exploitation tooling.

## Performance and scale

The `--core` path streams the file: it reads only the ELF header, the
program-header table, and the small `NT_FILE` note by seeking, so recovery is
constant memory and time regardless of core size. An 8 GB core parses in under a
second with about 2 MB peak RSS, so 32 to 64 GB cores cost the same.

```bash
sentinel-memory-parser --core core --scan-memory --threads 8   # parallel PT_LOAD carving
sentinel-memory-parser --core core --format paths > base.txt   # record a baseline
sentinel-memory-parser --core core --baseline base.txt         # incremental: only new mappings
sentinel-memory-parser --core core --scan-memory --resume ck.txt  # resumable
sentinel-memory-parser --core core --format digest             # integrity fingerprint
sentinel-memory-parser --core core --diff base.txt             # what loaded/unloaded since
```

- `--scan-memory`: carve path strings from `PT_LOAD` memory, surfacing modules
  absent from `NT_FILE` (dlopen'd then unlinked, or paths in anonymous mappings).
  A string heuristic; treat extra hits as leads, not proof. Off by default.
- `--threads N`: scan `PT_LOAD` segments across N workers (default: CPU count).
- `--baseline FILE`: drop paths already seen in a previous `--format paths` run.
- `--resume FILE`: checkpoint after each segment; an interrupted scan restarts
  where it stopped. Carving streams in 1 MB chunks, so memory stays flat.
- `--format digest`: a deterministic fingerprint of the loaded set; a changed
  hash means the loaded set changed.
- `--diff SNAPSHOT`: print what loaded (`+`) or unloaded (`-`) since a prior
  `--format paths` capture.

## Windows capture

On Windows the parser captures a live process via `dbghelp!MiniDumpWriteDump`
(raw FFI, no extra crates), then analyzes the minidump:

```bash
sentinel-memory-parser 1234 --capture-dump proc.dmp  # capture live PID, then analyze
```

`--capture-dump` needs rights to open the target (same user, or Administrator for
another user's or an elevated process). Recovered DLLs appear under
`shared_objects`.

## Pipeline with the agent

`--format agent` emits a JSON array of loaded top-level import names, which
[`../agent`](../agent) consumes:

```bash
sentinel-memory-parser 1234 --format agent > target.json
cd ../agent && python -m sentinel_agent.cli scan --snapshot target.json
```

## Scope and limits

- Live acquisition is `/proc` on Linux and `MiniDumpWriteDump` on Windows. macOS
  live capture is not built; pass a saved maps file or a core/minidump instead.
- Inline-hook detection is relocation-aware for ELF (any class and byte order)
  and PE. A section packed or compressed at rest, or a different build of the
  module, is not reported, because it differs wholesale rather than as a
  localized patch.
- `--dump` reads the whole minidump into memory; fine for normal dumps.
- Recovering modules from in-memory interpreter structures (walking CPython's
  module table, for example) is not built.
- Process captures are the scope here. Full-system rootkit and hidden-process
  analysis is Volatility's domain; the orchestrator wraps it.

## Tested

`cargo test` runs 58 unit tests: maps, recovery, core `NT_FILE` round-trip across
ELF class and endianness, `PT_LOAD` carving, anomaly detection, IOC and signature
scanning, SHA-256 vectors, integrity, ELF and PE inline-hook ground truth,
minidump memory streams, and malformed/overflow safety. `cargo test --features
yara` adds 2 for the yara-x engine. CI also generates a real Linux core with
`gcore` (confirms `libc` recovery) and captures a real minidump on Windows
(confirms `ntdll.dll`).
