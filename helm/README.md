# helm

Skeleton chart that deploys the agent as a DaemonSet (one per node).

```bash
helm install sentinel ./helm
```

Not production-ready: no RBAC, resource limits, serviceaccount, or results sink
yet — those land with the graph engine and dashboard.
