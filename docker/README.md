# docker

`Dockerfile.agent` packages the Python agent. Build from the **repo root** (the
Dockerfile copies `agent/`):

```bash
docker build -f docker/Dockerfile.agent -t sentinel-agent .
docker run --rm sentinel-agent scan --json
```

Images for the Rust parser, graph engine and dashboard come as those components
land.
