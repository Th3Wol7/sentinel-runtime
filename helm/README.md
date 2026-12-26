# helm

Deploys the **control plane** (Deployment + Service + Secret, optional PVC) and
the **agent fleet** (DaemonSet that enrolls with the in-cluster control plane).

```bash
# build + load the images your cluster can pull (example with kind):
docker build -f docker/Dockerfile.control -t sentinel-control:0.1.0 .
docker build -f docker/Dockerfile.agent   -t sentinel-agent:0.1.0   .

helm install sentinel ./helm \
  --set controlPlane.corsOrigins=https://dashboard.example.com
```

Tokens are generated and stored in a Secret on first install and **preserved
across `helm upgrade`** (the template reads the existing Secret). Read the admin
token:

```bash
kubectl get secret sentinel-control -o jsonpath='{.data.admin-token}' | base64 -d
```

## Key values

| Value | Default | Purpose |
|-------|---------|---------|
| `controlPlane.enabled` | `true` | deploy the server |
| `controlPlane.corsOrigins` | `""` | origins allowed to call the API (the dashboard) |
| `controlPlane.existingSecret` | `""` | use your own Secret (`admin-token`, `enroll-token`) instead of generated |
| `controlPlane.persistence.enabled` | `false` | PVC for the SQLite registry (else `emptyDir`, non-durable) |
| `controlPlane.service.type` | `ClusterIP` | set `LoadBalancer`/`NodePort` to expose |
| `agent.enabled` | `true` | run the per-node DaemonSet |
| `agent.heartbeatSeconds` | `30` | heartbeat interval |

## Connect the dashboard

```bash
kubectl port-forward svc/sentinel-control 8787:8787
```

Then open the dashboard Fleet view → `http://localhost:8787` + the admin token.

## Known limits

- Agents re-enroll on pod restart (ephemeral `/tmp` state), so restarts create
  new fleet entries. Durable per-node identity is future work.
- `emptyDir` by default — enable persistence for a registry that survives a
  control-plane restart.
- Tokens are bearer secrets: expose the service over TLS (ingress/termination)
  before leaving the cluster, and scope `corsOrigins` (never `*`).
