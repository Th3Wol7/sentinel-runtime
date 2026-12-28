# Sentinel Runtime as an AI skill (MCP)

Sentinel Runtime ships an **MCP server** (`sentinel-mcp`) that exposes its
analysis as tools any MCP-capable AI client can call. MCP (Model Context
Protocol) is a vendor-neutral standard, so one server works across Claude,
OpenAI Codex/ChatGPT, Google Antigravity, and other MCP clients.

## Tools exposed

| Tool | What it does |
|------|--------------|
| `analyze_runtime_risk` | Rank a workload's vulnerabilities by runtime risk — what loaded, what is reachable, what is exploitable. Takes `source` (app tree), `snapshot` (loaded-modules JSON), and/or `core` (ELF core dump). Returns findings JSON. |
| `generate_report` | Render a findings JSON file as an `executive`/`technical`/`incident` report in `md`/`html`/`csv`. |

## No-dependency alternative: a skill

Don't want the MCP server at all? [`plugin/claude/skills/analyze-runtime-risk/SKILL.md`](./claude/skills/analyze-runtime-risk/SKILL.md)
is a self-contained skill that teaches an agent to drive the Sentinel CLIs
directly — no `mcp` package, no server process. It ships inside the Claude Code
plugin and is auto-discovered when the plugin is installed.

## Install the server (once)

`sentinel-mcp` shells out to the Sentinel CLIs, so install them together:

```bash
pip install ./backend/agent ./backend/reachability \
            ./backend/orchestrator ./backend/reporting ./backend/mcp-server
sentinel-mcp            # serves on stdio; your AI client launches this for you
```

The generic server definition every client understands is [`mcp.json`](./mcp.json):

```json
{ "mcpServers": { "sentinel-runtime": { "command": "sentinel-mcp", "args": [] } } }
```

## Add it to each platform

- **Claude Code** — this repo *is* a plugin marketplace. In Claude Code:
  ```
  /plugin marketplace add Th3Wol7/sentinel-runtime
  /plugin install sentinel-runtime@th3wol7
  ```
  (Manifests: [`.claude-plugin/marketplace.json`](../.claude-plugin/marketplace.json) and
  [`plugin/claude/.claude-plugin/plugin.json`](./claude/.claude-plugin/plugin.json).)
- **Claude Desktop** — add the `mcp.json` `sentinel-runtime` block to the
  `mcpServers` object in `claude_desktop_config.json`, then restart.
- **OpenAI Codex CLI** — append [`plugin/openai/codex-config.toml`](./openai/codex-config.toml)
  to `~/.codex/config.toml`, then restart Codex.
- **Google Antigravity / other MCP clients** — add the `mcp.json` server block
  to the client's MCP settings.
- **ChatGPT (Apps / connectors)** — ChatGPT connectors need a **remote** MCP
  endpoint, not stdio. Expose `sentinel-mcp` over HTTP with a stdio→HTTP bridge
  (e.g. `npx supergateway --stdio "sentinel-mcp"`), host it, then add that URL as
  a connector in ChatGPT developer mode.

## Publishing to the marketplaces

You submit these yourself under your own account — the repo ships everything needed.

### Anthropic (Claude plugin marketplace)
1. The repo already contains the marketplace + plugin manifests above, so anyone
   can `\/plugin marketplace add Th3Wol7/sentinel-runtime` directly from GitHub.
2. To list in a public/community marketplace, follow Anthropic's Claude Code
   plugin documentation for submitting your marketplace repo.

### OpenAI (ChatGPT apps / connectors)
1. Stand up the remote MCP endpoint (see ChatGPT row above) on a stable URL.
2. In the OpenAI platform, create an app/connector pointing at that MCP URL and
   follow OpenAI's Apps SDK submission + review steps.

> Store submission UIs and requirements change; treat the official Anthropic and
> OpenAI docs as the source of truth. The artifacts here (MCP server, `mcp.json`,
> Claude manifests, Codex config) are what those flows consume.
