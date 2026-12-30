# Sentinel Runtime plugin and MCP tools

The plugin starts `sentinel-mcp` over stdio. Its bundled skill uses the same tools. For another MCP client, use [mcp.json](mcp.json) and point the command to the executable in your virtual environment.

## Install

Run from the repository root in a dedicated Python 3.12 environment.

```sh
python -m pip install ./backend/agent ./backend/reachability ./backend/graph-engine ./backend/vulnintel ./backend/assistant "./backend/control-plane[local]" ./backend/orchestrator ./backend/reporting ./backend/mcp-server
```

Restart the client and call `capabilities` to list named operations and enabled permissions. The CLI tools `sentinel-orchestrate` and `sentinel-report` must be on PATH. For the bundled marketplace plugin, register `Th3Wol7/sentinel-runtime` and install `sentinel-runtime@th3wol7` in a compatible client.

## Try a Windows scan without sending names to NVD

1. On the Windows host, enable `SENTINEL_MCP_LOCAL=1` for the server process. Restart the MCP client so the server receives the setting.
2. Call `capabilities`. Check that `enabled.LOCAL` is true and `installed-scan` appears under `workstation`. The `configured` flag describes whether a control plane URL was supplied. It does not test connectivity.
3. Call the `workstation` tool with these arguments.

```json
{"operation":"installed-scan","body":{"action":"start"},"category":"Running","limit":20}
```

4. Read `state`, `done`, `counts` and `warnings`. The scan groups the complete inventory. The category filters the returned rows. A running badge requires a process match. A registered product with no process match can still need an update.
5. Read the same scan with the following call. Use `status` for later pages. Another `start` after completion creates a new snapshot.

```json
{"operation":"installed-scan","body":{"action":"status"},"category":"Update","offset":0,"limit":20}
```

For each match compare the publisher, version, rule and CVE IDs with the installed build. `total` counts rows in the selected category before paging. A product without a verdict stays **Unchecked**. For broader coverage, first obtain consent, enable `SENTINEL_MCP_ONLINE=1` and include `"online":true` in the **start body**. Use `{"operation":"installed-scan","body":{"action":"stop"}}` to interrupt live checks.

## Retrieve a saved SBOM

Set the URL and a viewer credential for the report owner. Call `dashboard_read` with `{"operation":"reports"}`. Copy the selected report’s ID into `{"operation":"cyclonedx","id":"REPORT_ID"}`. If you receive 404, check the account and server. To review the supporting evidence, use `report` with the same ID.

## Operator settings

Set these in the MCP server environment. Keep credentials in the client’s private secret store. Never paste passwords, codes or keys into prompts. Each stdio server belongs to one trusted user.

| Variable | Purpose |
| --- | --- |
| `SENTINEL_MCP_LOCAL=1` | Enable workstation handlers on the computer running the server. This runs a separate in-memory scan session with no browser token or listening port. Client calls can expose inventory to the client. |
| `SENTINEL_MCP_ONLINE=1` | Allow online workstation checks, assisted investigation and online capture analysis. Installed scans still require explicit online selection. |
| `SENTINEL_MCP_URL` | Trusted control plane origin. Use HTTPS or HTTP on loopback. No redirects. |
| `SENTINEL_MCP_TOKEN` | Least-privilege bearer token. Alternatively configure `SENTINEL_MCP_USERNAME`, `SENTINEL_MCP_PASSWORD` and optional `SENTINEL_MCP_CODE` and call `sign_in`. |
| `SENTINEL_MCP_WRITE=1` | Allow capture uploads and changes subject to the server’s role checks. Named writes also require `confirm=true`. User creation and password changes read `SENTINEL_MCP_NEW_PASSWORD`. MFA changes read `SENTINEL_MCP_CODE`. |
| `SENTINEL_MCP_SECRETS=1` | Enable enrollment token retrieval, key creation and MFA setup. These return secrets to the client. Leave disabled unless the client is trusted to receive them. |
| `SENTINEL_MCP_INPUT` | Directory for `analyze_capture` and `inspect_artifact` inputs. Use relative names, up to 64 MiB per file. The two original CLI tools retain their existing filesystem access. |
| `SENTINEL_MCP_FRONTEND` | Absolute path to this checkout’s trusted `frontend` directory for shared import, redaction and export code. Requires Node 22.14 or later. |

## Workflows

- **Windows**. Call `workstation` with `{"operation":"installed-scan","body":{"action":"start"}}`. Use `status` for subsequent pages and `stop` to interrupt. Use `category` to select Running, Update, Review, Unchecked or No matches. List fields default to 50 entries. Set `offset` and `limit` to page through them. Use `installed` for raw evidence. See the [scan guide](../docs/user-guide.md#review-windows-registrations) before opting into live queries.
- **This computer**. Use `workstation` with `processes` and optional watch list, then `capture` with the exact PID and start time. Use `review` with start, status or stop for the online workstation report. Use `scan` with start, status or cancel for a user-selected folder. Use `advisories` with package IDs and `nvd` with name/version or a confirmed CPE. The native folder picker needs an interactive desktop.
- **Runtime analysis**. Use `analyze_runtime_risk` for CLI analysis and `generate_report` for formatted findings. Use `analyze_capture` for server analysis with optional build inventory and source archive. Use `inspect_artifact` for HAR summaries, report imports, graphs, findings and technical or executive exports.
- **Saved investigations**. Call `dashboard_read` with `operation` from `capabilities.read`. Supply `id` and `other` where shown in the route. Use `report`, `compare` and `cyclonedx` for evidence, differences and SBOMs. Use `search`, `notes`, `case` and `investigate` for cases.
- **Operations**. Read fleet, captures, timelines, inventory, feeds, queue, users, keys and audit data by name. For approved changes use `dashboard_write` with a name from `capabilities.write`, resource identifiers and the [API body](../docs/api-reference.md). For example, `configure_agent` takes `{"config":{"paused":true,"scan_interval":60}}`. Server authorization still applies.
