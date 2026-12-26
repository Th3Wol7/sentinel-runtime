# graph-engine — Runtime Attack Graph (design)

Not built yet. Builds an interactive Neo4j graph:

```
Application → Dependency → Loaded Module → Vulnerable Function
           → Exploit Path → Affected Process → Open Port → Cloud Instance
```

Nodes/edges are populated from the agent, reachability engine and host/cloud
metadata. The [`../dashboard`](../dashboard) renders it.
