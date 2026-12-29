# Container images

Build the images from the repository root. Create a [target workload snapshot](../../sentinel-validation/README.md) before running the agent. Mount the file read-only.

```sh
docker build -f infra/docker/Dockerfile.agent -t sentinel-agent .
docker run --rm --mount type=bind,src="$PWD/workload.json",dst=/workload.json,readonly sentinel-agent scan --snapshot /workload.json --json
docker build -f infra/docker/Dockerfile.control -t sentinel-control .
docker build -f infra/docker/Dockerfile.dashboard -t sentinel-dashboard .
```

The control plane includes the Rust memory parser. The dashboard serves static files with nginx. See [Docker Compose](../../docker-compose.yml) for the local stack and the [Helm chart](../helm) for Kubernetes.
