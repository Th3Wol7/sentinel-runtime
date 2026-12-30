# Choose the right Sentinel extension

**Do you want to operate Sentinel, discover plugins inside a workload or extend the scanner itself?**

| Goal | Where to begin | Result |
| --- | --- | --- |
| Run a dashboard task from a client | [MCP setup and permissions](../plugin/README.md) | The client calls named Sentinel operations. |
| Find Python extension points | [Runtime plugin discovery](#runtime-plugin-discovery) | A list of registered entry points in the inspected interpreter. |
| Add support for a new artifact or feed | [Extension points](#extension-points) | A new reader or adapter whose output existing code can consume. |

An installed entry point is a registration. To show that a plugin ran, exercise the feature and inspect module ownership and calls in the [target capture](../README.md#capture-your-first-run).

## Extension points
| Want to add… | Where | Shape |
|--------------|-------|-------|
| A new runtime's dependency recovery | [`runtimes/`](../backend/runtimes) | a module with `recover()/parse_*` returning `[{name, version, ecosystem}]` |
| A memory source (new OS, device) | [`memory-parser`](../backend/memory-parser) / [`pycore`](../backend/pycore) | produce the `Vec<String>` of mapped paths; downstream recovery is shared |
| A vulnerability source | [`vulnintel`](../backend/vulnintel) | a `parse()` + `fetch()` pair (see `epss`, `kev`, `poc`) |
| An LLM provider | [`assistant/providers.py`](../backend/assistant/sentinel_assistant/providers.py) | add a branch to `build_request` returning `(url, headers, body, parse)` |
| A report format | [`reporting/render.py`](../backend/reporting/sentinel_report/render.py) | a `to_<fmt>(report)` renderer |
| An attack-graph layer | [`graph-engine/build.py`](../backend/graph-engine/sentinel_graph/build.py) | add nodes/edges from events/context |

Add a test beside the existing tests for the module you changed. Include an input that should match and one that should be ignored.

## Runtime plugin discovery
Which commands or extensions has a Python distribution registered? Run this with the target environment’s interpreter and `sentinel_agent` available. Running it in a separate scanner environment lists the scanner’s registrations.

```python
from sentinel_agent import plugins

print(plugins.discover("console_scripts"))
```

Each row gives the entry point group, name and Python import target. Call `plugins.discover()` without a group to include framework extensions. A registration means a plugin is available. To establish loading or execution, look for a module or call observation in the workload capture.

## Dashboard tools over MCP

The [plugin guide](../plugin/README.md) covers workstation scans, capture analysis, report exports, investigation and control plane operations. Run `capabilities` to discover tool permissions and operation names.
