# Plugin Guide

Sentinel is built from small packages with stable seams, so most extension is
"add a module + a function," not a framework.

## Extension points
| Want to add… | Where | Shape |
|--------------|-------|-------|
| A new runtime's dependency recovery | [`runtimes/`](../backend/runtimes) | a module with `recover()/parse_*` returning `[{name, version, ecosystem}]` |
| A memory source (new OS, device) | [`memory-parser`](../backend/memory-parser) / [`pycore`](../backend/pycore) | produce the `Vec<String>` of mapped paths; downstream recovery is shared |
| A vulnerability source | [`vulnintel`](../backend/vulnintel) | a `parse()` + `fetch()` pair (see `epss`, `kev`, `poc`) |
| An LLM provider | [`assistant/providers.py`](../backend/assistant/sentinel_assistant/providers.py) | add a branch to `build_request` returning `(url, headers, body, parse)` |
| A report format | [`reporting/render.py`](../backend/reporting/sentinel_report/render.py) | a `to_<fmt>(report)` renderer |
| An attack-graph layer | [`graph-engine/build.py`](../backend/graph-engine/sentinel_graph/build.py) | add nodes/edges from events/context |

Each seam has pure, testable functions, follow the neighbouring tests.

## Runtime plugin discovery
Sentinel also *detects* plugin systems in the target. Python plugins are
registered via `importlib.metadata` entry points; `sentinel_agent.plugins`
enumerates them:

```python
from sentinel_agent import plugins
plugins.discover("console_scripts")   # [{group, name, value}, ...]
plugins.discover()                    # every installed entry point
```

This surfaces dynamically-loaded extensions (framework plugins, CLI entry
points) a static dependency list would miss.

## Use Sentinel inside an AI client (MCP)
Sentinel ships an MCP server (`sentinel-mcp`, in [`backend/mcp-server`](../backend/mcp-server))
that exposes `analyze_runtime_risk` and `generate_report` to any MCP-capable
client — Claude, OpenAI Codex/ChatGPT, Google Antigravity, and others. Install
and marketplace-submission steps are in [`plugin/`](../plugin).
