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
| `agent.workloadDirectory` | empty | Optional existing host directory mounted read-only at `/captures` |
| `dashboard.enabled` | `false` | serve the static UI (nginx) in-cluster |
| `ingress.enabled` | `false` | expose dashboard at `/` and API at `/v1`, `/healthz` |
| `ingress.host` / `ingress.className` | `sentinel.local` / `""` | ingress host + class |

For [cooperative capture](../../docs/user-guide.md#monitor-cooperating-workloads), provide a dedicated directory on each node. Mount only the intended publisher path into each workload. Set `SENTINEL_NODE` from `spec.nodeName`, `SENTINEL_POD` from `metadata.name` and `SENTINEL_NAMESPACE` from `metadata.namespace` using the Downward API. The agent accepts a different hostname when the capture declares a pod on the configured node. These fields are workload assertions. Restrict directory writers and use a single trust domain.

## Dashboard behind an Ingress

```bash
docker build -f docker/Dockerfile.dashboard -t sentinel-dashboard:0.1.0 .
helm install sentinel ./helm \
  --set dashboard.enabled=true \
  --set ingress.enabled=true --set ingress.className=nginx \
  --set ingress.host=sentinel.example.com
```

The Ingress serves the dashboard at `/` and routes `/v1` + `/healthz` to the
control plane, so the Fleet view calls the API **same-origin**, enter the
ingress URL as the control-plane address, no CORS needed. (Both are verified on
a real kind cluster in CI: PVC durability across a pod restart, token
preservation across `helm upgrade`, and ingress routing to both services.)

## Connect the dashboard

```bash
kubectl port-forward svc/sentinel-control 8787:8787
```

Then open the dashboard Fleet view → `http://localhost:8787` + the admin token.

## Known limits

- Agents re-enroll on pod restart (ephemeral `/tmp` state), so restarts create
  new fleet entries. Durable per-node identity is future work.
- `emptyDir` by default, enable persistence for a registry that survives a
  control-plane restart.
- Tokens are bearer secrets: expose the service over TLS (ingress/termination)
  before leaving the cluster, and scope `corsOrigins` (never `*`).

## Optional analysis workers

Build the [PostgreSQL image](../../docs/operations.md) and set the control plane image repository and tag to that build. Set `controlPlane.databaseSecret` to the name of an existing Secret with key `url` containing the PostgreSQL connection URL. Set `controlPlane.workers=2` for two queue consumers and leave SQLite persistence disabled. The chart does not provision the database. Workers default to zero.
