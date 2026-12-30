# Deploy Sentinel with Helm

**What does a successful installation give me?** By default the chart creates a control plane and an agent DaemonSet. The dashboard is optional. Agents can enroll and send heartbeats before a workload publishes anything. The default registry is temporary.

## Test on a local kind cluster

Use a disposable cluster named `sentinel`, Docker, kind, kubectl and Helm. Verify the current context before installing. Run from the repository root. For a remote cluster, publish the images to a registry the nodes can reach and set the corresponding image repositories and tags in [values.yaml](values.yaml).

```sh
kind create cluster --name sentinel --config .github/kind-multinode.yaml
kubectl config current-context
docker build -f infra/docker/Dockerfile.control -t sentinel-control:0.1.0 .
docker build -f infra/docker/Dockerfile.agent -t sentinel-agent:0.1.0 .
kind load docker-image sentinel-control:0.1.0 sentinel-agent:0.1.0 --name sentinel
helm lint infra/helm
helm install sentinel ./infra/helm --set controlPlane.persistence.enabled=true --wait --timeout 180s
kubectl get pods,pvc
kubectl rollout status daemonset/sentinel-agent
```

Check that the context is `kind-sentinel`, the control pod is ready and the claim is `Bound`. The example enables SQLite persistence. A pending claim needs a working storage class. If a pod shows `ImagePullBackOff`, compare the image name and tag with the images on the node.

## Connect the dashboard

Keep `kubectl port-forward svc/sentinel-control 8787:8787` running in a terminal. In another, run `curl --fail http://127.0.0.1:8787/healthz`. For a separate dashboard origin, set `controlPlane.corsOrigins` to that exact origin when installing or upgrading. Sign in with the configured account. The installation notes show how to retrieve the generated password in a private terminal.

The chart reuses its generated Secret on upgrade. If you provide `controlPlane.existingSecret`, supply `admin-token` and `enroll-token`. Supply `admin-user` and `admin-password` for a local account. Do not paste generated values into tickets.

## Key values

| Value | Default | Purpose |
|-------|---------|---------|
| `controlPlane.enabled` | `true` | deploy the server |
| `controlPlane.corsOrigins` | `""` | origins allowed to call the API (the dashboard) |
| `controlPlane.existingSecret` | `""` | use your own Secret (`admin-token`, `enroll-token`) instead of generated |
| `controlPlane.persistence.enabled` | `false` | Retain SQLite data when the control pod is replaced. The default uses `emptyDir`. |
| `controlPlane.service.type` | `ClusterIP` | set `LoadBalancer`/`NodePort` to expose |
| `agent.enabled` | `true` | run the per-node DaemonSet |
| `agent.heartbeatSeconds` | `30` | heartbeat interval |
| `agent.workloadDirectory` | empty | Optional existing host directory mounted read-only at `/captures` |
| `dashboard.enabled` | `false` | serve the static UI (nginx) in-cluster |
| `ingress.enabled` | `false` | expose dashboard at `/` and API at `/v1`, `/healthz` |
| `ingress.host` / `ingress.className` | `sentinel.local` / `""` | ingress host + class |

For [cooperative capture](../../docs/user-guide.md#monitor-cooperating-workloads), provide a dedicated directory on each node. Mount only the intended publisher path into each workload. Set `SENTINEL_NODE` from `spec.nodeName`, `SENTINEL_POD` from `metadata.name` and `SENTINEL_NAMESPACE` from `metadata.namespace` using the Downward API. The agent accepts a different hostname when the capture declares a pod on the configured node. These fields are workload assertions. Restrict directory writers and use a single trust domain.

## Dashboard behind an Ingress

This example assumes the cluster already has an nginx ingress controller. Use the class installed in your cluster. Make the dashboard image available to every node. For the kind example, upgrade the same release so the existing settings remain in place.

```sh
docker build -f infra/docker/Dockerfile.dashboard -t sentinel-dashboard:0.1.0 .
kind load docker-image sentinel-dashboard:0.1.0 --name sentinel
helm upgrade sentinel ./infra/helm --reuse-values --set dashboard.enabled=true --set ingress.enabled=true --set ingress.className=nginx --set ingress.host=sentinel.example.com --wait
```

Point the chosen host at the ingress address. Check `/` for the dashboard and `/healthz` for the API. Requests to `/v1` use the same origin. If the page opens but login fails, inspect the API route and the control service separately. Configure TLS before exposing bearer credentials beyond a local test.

## Known limits

An agent pod can lose its temporary identity and enroll again after replacement. Compare the node and enrollment time before counting hosts. A persistent control database preserves server records. It cannot preserve client state. Keep backups independent of the cluster.

## Optional analysis workers

Build the [PostgreSQL image](../../docs/operations.md) and set the control plane image repository and tag to that build. Set `controlPlane.databaseSecret` to the name of an existing Secret with key `url` containing the PostgreSQL connection URL. Set `controlPlane.workers=2` for two queue consumers and leave SQLite persistence disabled. The chart does not provision the database. Workers default to zero.
