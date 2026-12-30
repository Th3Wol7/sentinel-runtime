# Inspect native libraries in a process or saved dump

**Which files did this process map, and which observations need a closer look?** Start with the mapping list. Add memory scanning only if you need byte-level evidence. A mapping alone cannot establish a package version, a function call or compromise.

## Build and test

From `backend/memory-parser`, run the following commands with a Rust toolchain. The optional YARA build enables rule files. Put `target/release` on PATH for the examples below.

```sh
cargo test --locked
cargo build --release --locked
```

For YARA support run `cargo test --locked --features yara` and `cargo build --release --locked --features yara`. Use the feature-enabled binary for `--yara-rules`.

## Sources

Use a PID only for a process you are authorized to inspect. With no target, the Linux parser reads its own mappings. Use a saved file when another reviewer needs to repeat the same observation.

```bash
sentinel-memory-parser                   # this process (/proc/self/maps)
sentinel-memory-parser 1234              # PID 1234
sentinel-memory-parser --maps dump.txt   # a saved /proc/<pid>/maps
sentinel-memory-parser --core core.1234  # an ELF core dump
sentinel-memory-parser --dump proc.dmp   # a Windows minidump
sentinel-memory-parser 1234 --format json
```

The ELF reader uses `NT_FILE` notes when available. Missing notes or pages limit recovery. A saved minidump can be parsed on another operating system. Treat dump contents as private.

## What it recovers

- `python_top_level`: import names whose package files are mapped (loaded).
- `shared_objects`: native `.so` / `.dll` libraries mapped in.
- `distributions`: package names from `.dist-info` / `.egg-info` (installed).

## Memory forensics

`--format json` also reports `anomalies`, `signature_hits`, and `iocs`. Anomaly
detection highlights regions that merit inspection in
`/proc` maps, ELF cores, and minidumps:

- `unbacked_exec`: executable memory with no file behind it.
- `rwx`: writable and executable memory.
- `floating_header`: a PE/ELF header mapped with no backing file.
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

`--format agent` writes a JSON array of import names inferred from paths. To check versions, use a target inventory from the same workload.

```sh
sentinel-memory-parser --maps dump.txt --format agent > modules.json
sentinel-orchestrate --snapshot modules.json --inventory versions.json --json
```

The [agent scan command](../agent/README.md) needs a complete workload snapshot. A module list lacks the required identity and inventory. To recover Python imports with no mapped file, use [pycore](../pycore/README.md).

## Scope and limits

- Live acquisition uses Linux process maps or Windows minidumps. On macOS use a supported saved file.
- Minidumps are read into memory. Limit input sizes and isolate untrusted artifacts.
- A file path can point to a different build after an update. Compare the captured process with a trusted copy of the same build before attributing a byte difference to tampering.
- Treat executable anonymous regions and signature matches as leads. Runtime code generation, legitimate patching and missing pages can change the result.

## Tested

The [CI workflow](../../.github/workflows/ci.yml) checks default and YARA builds, Linux core recovery and a native Windows self-capture. For throughput and memory measurements, see [the benchmark conditions](../../docs/benchmarks.md).
