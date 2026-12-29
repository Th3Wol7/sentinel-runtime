# graph-engine: Runtime Attack Graph

Turns orchestrator findings into an attack graph and exports it for Neo4j
(Cypher) or the dashboard (JSON). No database required to *build* the graph;
the Cypher imports into Neo4j when you want the interactive view.

## Model

```
(Application) -DEPENDS_ON-> (Package) -HAS_VULNERABILITY-> (CVE) -IN_FUNCTION-> (Function)
(Application) -REACHES {risk}-> (Function)      # only when the vuln is reachable
```

The **REACHES** edge is the exploit path: it exists only for a vulnerable
function the app can actually reach (reachability/runtime verdict from the
orchestrator). With `context=`, optional `Process` / `Port` / `CloudInstance`
nodes extend the chain toward the attack surface, added only when that host
data is supplied, never faked.

## Use

```bash
sentinel-orchestrate --snapshot workload.json --source ./app --json | sentinel-graph --format cypher | cypher-shell
sentinel-graph --input findings.json --format json       # for the dashboard
```

## Tests

```bash
pytest -q   # 4 tests: node/edge model, reachable-only exploit edge, context nodes, Cypher export
```

## Known limits

- Builds the data-grounded part of the spec chain (app → package → CVE →
  function → exploit path). Loaded-module, process, port and cloud-instance
  nodes need host/runtime context passed in `context=`; wiring that from a live
  host is future work.
- Emits portable Cypher `MERGE` statements rather than using a Neo4j driver, so
  there's no DB dependency. Point the output at `cypher-shell` or the HTTP API.
