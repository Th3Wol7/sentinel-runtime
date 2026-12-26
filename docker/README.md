# docker

`Dockerfile.agent` packages the Python agent. Build from the **repo root** (the
Dockerfile copies `agent/`):

```bash
docker build -f docker/Dockerfile.agent -t sentinel-agent .
docker run --rm sentinel-agent scan --json
```

`Dockerfile.control` packages the control plane (stdlib only):

```bash
docker build -f docker/Dockerfile.control -t sentinel-control .
docker run --rm -p 8787:8787 -e SENTINEL_ADMIN_TOKEN=... -e SENTINEL_ENROLL_TOKEN=... sentinel-control
```

Both images are what the [Helm chart](../helm) deploys. Images for the Rust
parser, graph engine and dashboard come as those components land.
