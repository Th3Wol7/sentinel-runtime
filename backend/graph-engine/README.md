# Read a graph without overstating the evidence

**Why does a package connect to a vulnerability or function?** First identify which graph you opened. Sentinel produces two views with different inputs.

| View | Input | What the view preserves |
| --- | --- | --- |
| Dashboard **Runtime Graph** | A full analysis | Components with and without findings, capture identity, observed and inferred relationships, evidence pointers |
| `sentinel-graph` | An array of orchestrator findings | A focused view of the application, affected packages, CVEs and functions. Components absent from the array cannot appear. |

## Follow a relationship

In the [validation report](../../sentinel-validation/README.md), find the `CALLED` edge for `yaml.load`. Check `observed`, follow `evidence_source` in the original report and compare `artifact` with the capture digest. A call proves the named function ran during collection. The arguments and whether an attacker controlled them remain separate questions.

The findings graph uses `DEPENDS_ON`, `HAS_VULNERABILITY` and `IN_FUNCTION` to connect the application to a listed function. It adds `REACHES` only when a positive reachability result has a path ending at that function or its observed execution. Check `observed` to distinguish a traced call from a source-code inference. The confidence number describes the evidence method. It cannot predict exploitation.

## Export a findings graph

Run these commands from the repository root after [installing the CLIs](../../docs/user-guide.md#install-the-analysis-tools) and generating the validation capture.

```sh
sentinel-orchestrate --snapshot validation-run/workload.json --json > findings.json
sentinel-graph --input findings.json --format json > findings-graph.json
sentinel-graph --input findings.json --format cypher > findings.cypher
```

The JSON contains `nodes` and `edges`. Inspect the generated Cypher before importing it into a graph database. It uses `MERGE` statements, which can change an existing graph. No database is required to generate either file.

The Python [builder](sentinel_graph/build.py) can also consume supplied host and timeline context. A package match alone cannot establish a listener, connection or cloud identity. For publication from a verified bundle, follow [Publish a verified graph](../../docs/operations.md#publish-a-verified-graph).

Run `python -m pytest -q backend/graph-engine` to check construction and exports.
