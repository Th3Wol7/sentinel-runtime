# Runtime operations

For production controls, use the [protected pilot guide](production.md). The examples below describe development defaults.

## Collect snapshots from the target

Create a private directory per workload. Give the target write access and the enrolled agent read access. Keep the directory outside the application tree. Apply disk quotas and a retention schedule. Each sample adds a file and uploading it leaves the original in place.

For Python, wrap the part of the application you want to observe.

```python
from sentinel_agent.capture import monitor

with monitor("/srv/captures", interval=30):
    serve()
```

This writes an initial snapshot, samples every 30 seconds and captures again after a normal return. For Node.js, preload the CommonJS collector from the checkout. Set a sample interval in milliseconds (100 to 86400000) to record intermediate cache contents as well as the final snapshot.

```sh
SENTINEL_CAPTURE_PATH=/srv/captures/final.json SENTINEL_SAMPLE_MS=1000 \
  node --require "$PWD/backend/control-plane/sentinel_control/commonjs.cjs" app.cjs
```

For a JVM application, build the agent with JDK 17 or later. The interval is in seconds. Omit it for shutdown-only capture.

```sh
out=$(mktemp -d)
javac -d "$out" backend/runtimes/java/InventoryAgent.java
printf 'Premain-Class: InventoryAgent\n' > "$out/agent.mf"
jar cfm "$out/agent.jar" "$out/agent.mf" -C "$out" InventoryAgent.class
java -Dsentinel.interval=10 -javaagent:"$out/agent.jar=/srv/captures" -jar app.jar
```

The JVM collector maps loaded classes to readable JAR files via their code sources. It hashes the files and reads Implementation-Version when present. Bootstrap classes, class directories and the agent itself are excluded. A JAR can contain shaded dependencies that remain unidentified. Java and CommonJS support inventory, CycloneDX and replay. Synchronized snapshots add advisory matching for npm and identified Maven artifacts. These collectors do not trace method calls. Analyze a single file with `sentinel analyze snapshot.json --out result` or use the fleet.

## Track changes

Run `sentinel-fleet run --workload-dir /srv/captures --interval 30` after enrollment. Use TLS across hosts. In **Agent Fleet**, open a host and select **Load workload timeline**. The viewer API at `GET /v1/agents/<id>/timeline` orders the latest 100 retained uploads by capture time, skipping invalid or unzoned timestamps. Match each digest and capture ID to the downloaded artifact.

The first sample lists resident names. Later samples compare Python top-level modules or Node and Java package names within the same process instance and container. A missing name means it disappeared from the sampled set. It does not prove memory was freed. Short-lived loads between samples can be missed. Changes in instance or container IDs within a workload group may reflect different replicas. They cannot establish an exact restart time.

For Python and CommonJS set `SENTINEL_CLOUD_PROVIDER`, `SENTINEL_CLOUD_ACCOUNT`, `SENTINEL_CLOUD_REGION`, `SENTINEL_CLOUD_INSTANCE`, `SENTINEL_CLUSTER`, `SENTINEL_NAMESPACE`, `SENTINEL_POD`, `SENTINEL_NODE` and `SENTINEL_DEPLOYMENT` where known. Supply identifiers only. The graph treats operator labels as inferred context. A separate EC2 check can corroborate the account, region and instance. The graph retains the original evidence labels.

Select a baseline in **Reports** or use `GET /v1/reports/<before>/compare/<after>` for two reports you own. Compare equivalent workload paths and capture durations. The response identifies both evidence hashes, additions, removals and changes by component reference. A changed reference appears as removal and addition. **Timeline** → **Load case history** retrieves saved case events and notes separately from the current analysis.

## Control collection and upgrades

An administrator can replace policy in **Agent Fleet** or send `{"config":{"paused":false,"scan_interval":30}}` to `PUT /v1/agents/<id>/config`. Both keys are optional. Use whole seconds from 1 through 86400. The agent applies the policy on heartbeat. Pausing stops collection by the fleet agent while heartbeats continue. It does not disable sampling inside an application.

To opt into upgrade staging, add `--releases /srv/approved` to the fleet command. Protect the release directory and its approval file from workloads. Independently verify the publisher and place a newer `sentinel_agent-X.Y.Z-py3-none-any.whl` there. Put a JSON object mapping the numeric version string to its lowercase SHA-256 digest in `approved.json`. Request that version via the administrative upgrade action. Check the next heartbeat for staging status. Keep the service supervisor responsible for checking the pinned digest again, installing from `ready/`, restarting and rolling back. Remote requests cannot supply executable commands or install wheels.

## Run offline analysis workers

Use the existing synchronous analysis endpoint for immediate results. For queued work, submit an empty POST to `/v1/agents/<id>/captures/<capture>/jobs` with viewer credentials. Poll `GET /v1/jobs/<job>` with the same identity. On completion, retrieve `/v1/reports/<report_id>`. Failed jobs require a new submission. Without a worker the job stays queued. After 300 seconds another worker can reclaim an unfinished job. Only the current claim can commit the private report and completion status.

On one machine, run `sentinel-worker --db PATH` against the control plane's SQLite file. Use `--once` for one claim attempt. Use SQLite's backup API for live backups because writes can reside in the WAL. Keep the file on local storage.

For separate hosts install the optional driver with `python -m pip install 'psycopg[binary]>=3.2,<4'`. Set `SENTINEL_DATABASE_URL` to the same PostgreSQL connection URL on the control plane and workers. It overrides the file path. Use a dedicated empty database, a role able to create tables and triggers in its schema, authenticated TLS and managed secrets. Switching backends does not migrate SQLite data. Test backup and restore independently.

Build the two images below from the repository root. Provide `SENTINEL_DATABASE_URL`, `SENTINEL_ADMIN_TOKEN` and a distinct `SENTINEL_ENROLL_TOKEN` through your deployment environment.

```sh
docker build -f infra/docker/Dockerfile.control -t sentinel-control:0.1.0 .
docker build -f infra/docker/Dockerfile.postgres -t sentinel-control:pg .
export SENTINEL_IMAGE=sentinel-control:pg
docker compose -f infra/docker/compose.workers.yaml up -d --scale worker=2
```

The API binds to loopback on port 8787 by default. Supply an external PostgreSQL server accessible from the containers. For Kubernetes see the [chart settings](../infra/helm/README.md).

## Publish a verified graph

Install `python -m pip install 'neo4j>=5.26,<7'`. Configure `SENTINEL_GRAPH_URI`, `SENTINEL_GRAPH_USER`, `SENTINEL_GRAPH_PASSWORD` and optionally `SENTINEL_GRAPH_DATABASE` (default `neo4j`). Use an encrypted connection and a separate database per trust domain. Before concurrent publication, create a unique constraint on `SentinelReport.digest` and an index on `SentinelNode(report,id)`.

Run `sentinel-publish-graph BUNDLE_DIR` on an engine 2.4 bundle with report.json, capture.json and any original feed.json or build.cdx.json. Replay checks consistency before writing. Partial evidence remains partial. The transaction merges nodes and SENTINEL_LINK relationships by report digest. Keep the original evidence. Publication is explicit and does not synchronize report ownership, access changes or deletions. Restrict graph access and manage retention separately.

## Check runtime packages

Use a separate service environment with the local control package installed. Run only trusted workloads. Each command needs a new output directory.

```sh
sentinel run --esm --out web-node server.mjs
sentinel run --ruby --out gems app.rb
sentinel run --php --out php-app app.php
sentinel-sync --db feeds.db --export approved.json web-node/capture.json
sentinel analyze --feed approved.json --out reviewed web-node/capture.json
sentinel verify reviewed
```

ES module capture uses synchronous Node loader hooks available in Node 22.15+ and 24+. It records successful file source loads under `node_modules`. Loads can precede evaluation. The CommonJS cache remains a point-in-time observation. Ruby 3.3 matches loaded features to activated gem directories at exit. PHP 8.4 checks included files against conventional Composer 2 vendor paths at shutdown. Custom loaders, relocated dependencies and code loaded after the capture hook can be missed. Ruby and PHP currently supply inventory only.

For Java, include the agent’s capture JSON in the sync command. A single embedded Maven properties record must agree with the metadata path and any implementation version. Multiple coordinates or conflicting versions leave the JAR as a file observation. Synchronization discloses eligible package identifiers and versions. Missing snapshot keys stay unchecked. No non-Python collector proves advisory-specific calls.

## Verify a cloud resource or publish an SBOM

Both commands replay the bundle and compare its CycloneDX bytes first. Use an operator-controlled environment and review file names and package identifiers before any upload.

```sh
sentinel-integrate reviewed ec2 --account "$ACCOUNT" --region "$REGION" --instance "$INSTANCE"
sentinel-integrate reviewed dependency-track --url "$DTRACK_URL" --project "$PROJECT_UUID"
```

For EC2 use a trusted AWS CLI v2 installation with read-only DescribeInstances access. The captured provider must be `aws`. The three independent operator arguments must match the recorded context. Sentinel checks AWS’s returned account and instance in the selected region. Keep the timestamped resource result and report hash together. This does not attest that the target process ran on that host.

For Dependency-Track set `DTRACK_API_KEY` in a protected environment, use an HTTPS base URL and an existing project UUID. The command uploads the validated BOM and prints the processing token. Confirm processing in Dependency-Track before relying on the inventory. No project is created automatically.
