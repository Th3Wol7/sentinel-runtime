# Compare two process snapshots

**What changed between two observations?** The timeline compares process state at two points in time. A process that starts and exits between them can be invisible. Use the [fleet timeline](../../docs/operations.md#track-changes) for changes between uploaded workload captures.

## Record a controlled change

Install the [analysis tools](../../docs/user-guide.md#install-the-analysis-tools) on Linux. Use the same host and permissions for both snapshots. Keep the output private because it can contain process names and paths.

1. Run `sentinel-timeline snapshot > before.json`.
2. Start a test application you control and leave it running.
3. Run `sentinel-timeline snapshot > after.json`.
4. Run `sentinel-timeline diff before.json after.json --json`. Find the application’s PID and compare the event with both files.

The collector reads `/proc`. It can miss protected processes. It leaves connection data empty. For TCP peers, use [Scan this computer](../../docs/workstation.md).

## Interpret events

| Event | What changed | What to check |
| --- | --- | --- |
| `process_created` or `process_terminated` | A PID entered or left the observed set | Permissions, PID reuse and sampling interval |
| `library_loaded` or `file_opened` | A mapping or file descriptor appeared | The actual path and owning process |
| `module_injected` | A mapping matched a heuristic | Deleted files and generated code can also match |
| `privilege_escalation` | Effective UID changed to zero or an audit record shows an admin login | Check the event source and whether the action was authorized |

The event time reflects the observation. It cannot establish the precise time of a change between samples.

## Add control plane logins

Retrieve `GET /v1/audit` as an administrator and save its **audit array** as `audit.json`. The CLI expects a list of records with `ts`, `actor`, `action` and `target`. Passing the entire response object gives the wrong shape.

```sh
sentinel-timeline audit audit.json
sentinel-timeline build before.json after.json --audit audit.json --json > events.json
```

The builder merges the event streams in time order. Check host clocks before interpreting the sequence. Use `events.json` with the [incident report](../reporting/README.md).

Run `python -m pytest -q backend/timeline` to check event generation.
