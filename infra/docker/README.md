# Run Sentinel in containers

**Do you need a browser, an API or an analysis of a saved target?** A container sees its own environment. To inspect another application, give the scanner evidence collected from that target. To inspect your laptop, use the [desktop launcher](../../docs/user-guide.md#inspect-this-computer).

## Choose the image

| Image | Role | How to check it |
| --- | --- | --- |
| `sentinel-agent` | Read a supplied Python workload snapshot or run a fleet client | Compare the reported distributions with the target’s inventory. |
| `sentinel-control` | Serve the API, store reports and parse supported captures | Check `/healthz`, then submit a known fixture. |
| `sentinel-dashboard` | Serve static dashboard files through nginx | Load the page and connect to the correct API origin. |

## Analyze one capture

Create [the validation capture](../../sentinel-validation/README.md) first. From the repository root in a POSIX shell, mount only the input file, read-only.

```sh
docker build -f infra/docker/Dockerfile.agent -t sentinel-agent .
docker run --rm --network none --mount type=bind,src="$PWD/validation-run/workload.json",dst=/workload.json,readonly sentinel-agent scan --snapshot /workload.json --json
```

Look for `pyyaml` version `5.3` and the example advisory. If the mount fails, check that the source is a file and that the Docker host can read it.

## Test the API image without publishing ports

```sh
docker build -f infra/docker/Dockerfile.control -t sentinel-control .
docker run --rm -i --network none --entrypoint python sentinel-control - < sentinel-validation/image_check.py
docker build -f infra/docker/Dockerfile.dashboard -t sentinel-dashboard .
```

The check exercises capture, storage, report retrieval, CycloneDX and mapping recovery. Look for `Saved investigation replay matched` and `Mapping recovery passed`.

## Run a development stack

Use a private development host. The [Compose file](../../docker-compose.yml) publishes ports 8080 and 8787. Set a unique `SENTINEL_ADMIN_PASSWORD` and separate admin and enrollment tokens in a private environment before starting. Keep secrets out of version control.

```sh
docker compose config -q
docker compose up --build -d
curl --fail http://localhost:8787/healthz
```

Open `http://localhost:8080` and connect to `http://localhost:8787`. Use `docker compose ps` to check service status. Stop with `docker compose down`. For a multi-host service follow the [protected deployment guide](../../docs/production.md).
