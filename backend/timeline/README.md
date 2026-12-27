# timeline — incident timeline reconstruction

Reconstructs a chronological sequence of typed events during an incident from
two sources, merged and time-ordered:

- **Host events** — by diffing two process-state snapshots: `process_created`,
  `process_terminated`, `library_loaded`, `module_injected`, `file_opened`,
  `network_connection`, and `privilege_escalation` (euid → 0).
- **Control-plane events** — from the audit log: `user_login` and
  `privilege_escalation` (an admin session).

## Use

```bash
# On a Linux host, capture process state before/after (or on a schedule):
sentinel-timeline snapshot > t1.json
#   ... something happens ...
sentinel-timeline snapshot > t2.json

sentinel-timeline diff t1.json t2.json          # host events between snapshots
sentinel-timeline audit audit.json              # from sentinel-control /v1/audit
sentinel-timeline build t1.json t2.json --audit audit.json --json
```

A snapshot is `{"ts", "host", "procs": {pid: {comm, ppid, euid, maps[], fds[],
conns[]}}}`. `diff` is a pure function, so it works on snapshots from `/proc`, a
core dump, or any other source.

## Tests

```bash
pytest -q   # 6: all host event kinds from a snapshot diff, injected-vs-loaded,
            # audit -> login/escalation, and merged time ordering
```

## Known limits

- The live `/proc` collector is Linux-only and best-effort; it leaves `conns`
  empty (socket→pid correlation is future work) and needs privileges to read
  other users' processes.
- `module_injected` is a heuristic (mapped, file-less executable regions:
  `(deleted)`, `memfd:`, anonymous). Confirm with the memory-parser.
- Host-event timestamps are the snapshot time, not the exact moment — resolution
  is the snapshot interval. Tighter timing needs eBPF/auditd, out of scope here.
