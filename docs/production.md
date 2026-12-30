# Operate a protected Sentinel pilot

Use one deployment per trust domain. Keep a static SBOM and the existing vulnerability scanner. Use runtime priority for analyst review. The local demo, default Helm chart and ordinary worker example remain development configurations. They do not apply the controls below.

## Decide whether the pilot can accept traffic

| Check | Passing evidence | If it fails |
| --- | --- | --- |
| Feed | `/readyz` succeeds in production and a known target version has the expected coverage | Verify the database, feed age and inputs to the last synchronization. |
| Identity | An enrolled collector uploads its own workload and an unrelated account cannot retrieve a private report | Review role mapping, receipt verification and account scope. |
| Processing | A queued capture produces a retrievable report and a worker heartbeat is recent | Check the shared database, worker logs and failed job state. |
| Recovery | An isolated restore can retrieve an old report and its pinned feed | Keep the original store and fix the backup procedure before relying on retention. |

Use test accounts, synthetic captures and a disposable database for the first rehearsal. Keep the deployment’s key material separate from database backups. A successful health probe alone cannot establish these properties.

## Synchronize vulnerability intelligence first

Run `sentinel-sync` in the control environment with a persistent SQLite file or the PostgreSQL connection used by the API. Submit only inventories approved for disclosure. The synchronizer supports PyPI, npm and identified Maven artifacts. The synchronizer sends normalized package names and versions to OSV, queries FIRST for CVE scores and reads CISA KEV. It never submits the raw capture. Keep private names out of the approved set.

```sh
sentinel-sync --db /var/lib/sentinel/fleet.db --export feed.json approved/*.json
sentinel analyze --feed feed.json --out reviewed approved/orders.json
sentinel verify reviewed
```

Each run replaces the active coverage set with the union of supported versions in its inputs. Include all deployments still in service. A failed OSV request leaves the previous complete snapshot active. Missing enrichment remains unknown. A version absent from the snapshot is unchecked. Symbol mapping still depends on available package rules. JARs without unambiguous Maven coordinates remain unchecked.

Schedule refresh using the operator's scheduler. For example, run the following cron entry under the service account after setting PATH and providing database credentials through a protected wrapper or environment.

```cron
17 */6 * * * /opt/sentinel/bin/sentinel-sync --db /var/lib/sentinel/fleet.db /srv/approved/*.json
```

Monitor the exit code and `GET /readyz`. The default maximum age is 86400 seconds from the start of synchronization. Set `SENTINEL_FEED_MAX_AGE` on the API to change it. A missing production snapshot or expired active snapshot blocks new work. A queued job uses the digest pinned at admission even if the active feed changes. The production API rejects ad hoc online requests. Development stores without snapshots still use the small sample feed by default.

The digest appears in `metadata.configuration.feed_hash`. To recover the exact rules for replay, use `sentinel-sync --db PATH --snapshot DIGEST --export feed.json` with a new output file. Restrict feed access because it reveals software inventory. Keep historic snapshots with their reports and monitor database storage.

## Deploy the API with TLS and PostgreSQL

Use the image build commands in [runtime operations](operations.md). Provide a reachable PostgreSQL database, enable certificate verification on the connection (`sslmode=verify-full`) and mount the trusted CA where the clients can read it. Use a dedicated schema and role. Back up existing data before upgrading. The migration adds the advisory table and a nullable job digest. Drain legacy jobs before enabling production mode. Unpinned jobs cannot run in this mode.

Set these variables through the deployment environment. Do not commit secret files.

| Variable | Required value |
|---|---|
| SENTINEL_IMAGE | The PostgreSQL-enabled control image |
| SENTINEL_DATABASE_URL | The protected database URL for the API, sync command and workers |
| SENTINEL_ADMIN_TOKEN and SENTINEL_ENROLL_TOKEN | Distinct high-entropy secrets, at least 32 characters each |
| SENTINEL_KEYS_DIR | Absolute path to a dedicated private directory containing agents.json, initially `{}` |
| SENTINEL_CERT_DIR | Absolute path to a directory containing fullchain.pem and key.pem for the API hostname |
| SENTINEL_BIND | Optional host interface for HTTPS, default 127.0.0.1 |

Make the mounted files readable by the corresponding container account. Keep host access restricted. The chart and this Compose configuration do not manage secret rotation. Replace the keyring atomically and preserve historic verification material outside the service.

```sh
docker compose -f infra/docker/compose.production.yaml up -d --scale worker=2
docker compose -f infra/docker/compose.production.yaml cp approved/orders.json control:/tmp/orders.json
docker compose -f infra/docker/compose.production.yaml exec -T control sentinel-sync /tmp/orders.json
curl --fail https://YOUR_HOST:8443/readyz
```

The example syncs one input. Schedule refresh with the complete approved set. Use `/healthz` for liveness and `/readyz` for snapshot readiness. Monitor worker completions separately. The API uses Waitress on loopback behind the TLS proxy. `SENTINEL_PRODUCTION=1` and `SENTINEL_TLS_PROXY=1` are set by Compose. The second flag declares the operator's TLS boundary. It cannot verify the upstream configuration. Do not expose the internal listener.

The production profile restricts fleet data, case data, search, assistance and queue submission to administrators. Viewers can analyze their own uploads and read their personal reports. Direct uploads remain self-reported. File analysis uses two admission slots per API process. HTTP requests have a 32 MiB total limit. Use the offline parser for larger artifacts. The queue admits at most 1,000 queued or running jobs. Retry busy requests with backoff. Disposable analysis processes have a 150-second deadline and Linux resource limits. They share the service account and are not an independent security sandbox.

## Enroll a collector

1. Set `SENTINEL_PRODUCTION=1` on the agent and enroll over HTTPS using a trusted CA.
2. Generate a separate 32-byte random key for that agent, for example with `openssl rand -hex 32` under a private umask. Give only the trusted relay read access on the host. Set `SENTINEL_SIGNING_KEY` to the agent's private file path.
3. Map that enrollment ID to the same hex key in the server's agents.json. The API and workers read it from `SENTINEL_AGENT_KEYS`. Never include a signing key in an application image or capture directory.
4. Send a workload capture and queue analysis through `POST /v1/agents/<id>/captures/<capture>/jobs`. Retrieve the completed report as the submitting administrator. For replay retain the receipt in report.json, the original capture.json and the exported feed.json. Provide the correct keyring to the replay process.

The HMAC binds the enrolled ID, capture digest and process check. On a matching Linux host, the agent checks a supplied start time against the live PID in its own process namespace. A conflicting start time blocks upload. Short-lived processes, inaccessible /proc entries and other namespaces can leave only self-reported identity. A PID match cannot verify the module list. Anyone holding the shared key can create a receipt. The graph records the relay and the evidence remains separate from direct uploads. An imported receipt needs replay verification. Use a new enrollment and key on rotation.

## Interpret execution and risk

Python profiling covers the calling thread and Python threads started during the observation window on interpreters with thread profile hooks. Other processes, existing worker threads and unobserved native calls remain outside that window. Run one observation at a time in a dedicated target process. A periodic snapshot records residency only. Inspect `recovered.execution_coverage` and the Reports view before treating an absent call as meaningful.

Evaluate decisions against independently reviewed bundles with `python sentinel-validation/risk_validation.py reviews.json`. Supply a JSON array. Each entry names a relative bundle directory, a reviewer and one label per finding ID. Use the same deployment question and observation period for every review.

```json
[{"bundle":"orders","reviewer":"reviewer-id","labels":{"FINDING_ID":{"urgent":true,"supported":true,"reason":"Document the independent evidence here"}}}]
```

Include urgent and non-urgent findings across the set. Label urgency before seeing Sentinel scores. Label support separately by checking the evidence behind the claim. The evaluator replays every bundle, compares pre-deployment action with a high-or-critical severity baseline, and reports error rates and support by confidence tier. The synthetic controls test the arithmetic. They do not establish calibration, exploit probability or approval to block deployment.

## Restore before relying on the service

Take encrypted PostgreSQL backups with `pg_dump -Fc` and protect verification keys separately. Restore with `pg_restore --exit-on-error` into a new empty database. Keep workers stopped while checking restored jobs. Point a separate API at the restored database, verify readiness, retrieve a known report with its original owner and replay it with the original capture and pinned feed. Check another owner's denial and compare queue totals before switching traffic. To roll back, restore the pre-upgrade snapshot with its matching image and reconcile writes after the backup. Rehearse this in the target environment.

## Roll out the worker changes

Back up the database and verification keys. Drain existing work and stop old writers before upgrading. Start one new API process to apply the schema, then start workers on the same database. PostgreSQL schema revision 3 adds capture keys and worker heartbeats. Old captures remain readable. Replay deduplication starts with newly ingested artifacts.

1. Submit a canary with a verified collector receipt. Save the returned result ID and submit the identical bytes again through the same agent. Expect the same result ID.
2. Queue analysis. As an administrator, inspect `GET /v1/queue` for queued, running, complete and failed totals, oldest wait in seconds, expired leases and recent workers. Workers pulse between jobs at roughly 15-second intervals. After 310 seconds without a pulse, check the supervisor, database connection and resource limits. No worker history after a day means visibility is unknown.
3. Check the report and compare its artifact hash with the canary. A crashed worker’s claim expires after 300 seconds. A different worker can reclaim it. An old claim cannot publish after reassignment.
4. For a failed job, verify the original receipt key, feed and artifact before retrying. As the submitting administrator send `POST /v1/jobs/<id>/retry`. This keeps the original feed pin. A conflict can mean the job is already running, the capture is missing, the queue is full or the owner differs. Submit a new job to change the feed.

### Bound evidence retention

Retention is disabled until a worker receives `--retention-days N` or `SENTINEL_RETENTION_DAYS=N`, where N is a positive integer. Start one designated worker with the policy. Confirm backup, legal hold and recovery requirements before enabling deletion. The policy applies to all owners in the database.

At startup and approximately every five minutes the worker removes up to 500 expired terminal jobs, 500 unreferenced reports and 500 unreferenced workload captures with their result and deduplication rows. Age uses store timestamps. Active jobs keep their captures. A retained report keeps its job. Each nonempty pass writes an audit summary. Expired sessions and old worker heartbeats are also removed. Case records, evidence indexes, notes, advisory snapshots, exports and backups need separate policies. This is not a complete erasure mechanism.

### Install an approved release

Use a supervisor-owned directory with write access restricted to release operators. Follow [upgrade staging](operations.md#control-collection-and-upgrades). Keep both version digests approved through the rollback window. Run one installer at a time.

```sh
sentinel-release /srv/approved install 0.1.2
agent_python=$(sentinel-release /srv/approved verify)
"$agent_python" -I -m sentinel_agent.fleet --help
```

Replace the example version with your staged version. Installation uses a new virtual environment and a local wheel without network dependency resolution. The pointer changes only after package checks. Have the service supervisor use the verified interpreter with its existing fleet arguments and enrollment file. Restart and confirm the version and health on the next heartbeat. On failure, run `sentinel-release /srv/approved rollback`, verify again and restart. Rollback needs a previous verified slot. Retain the original service definition for the first migration. The supervisor must handle process restarts. Remote commands only stage releases.

### Restrict external identity

Configure a trusted HTTPS `SENTINEL_OIDC_USERINFO_URL`. Set `SENTINEL_OIDC_REQUIRED_GROUP` for admission and `SENTINEL_OIDC_ADMIN_GROUP` for administrative rights. Both read the configured groups claim. Optional `SENTINEL_OIDC_ISSUER` and `SENTINEL_OIDC_TENANT` require matching `iss` and `tid` from userinfo and a nonempty `sub`. Confirm your provider returns these claims. Enabling issuer or tenant changes report ownership to a scoped subject identifier. Test with a separate account before rollout. Existing email-owned history is not migrated automatically.

### Exercise failure and recovery

In a disposable environment run `python sentinel-validation/upgrade_drill.py` with uv and the local agent installed. It builds fixture wheels, upgrades, rolls back and rejects corrupted bytes. For database testing use [the soak procedure](benchmarks.md#operational-drills). Compare the recovered agent and report counts, inventory and hashes before changing any production connection string. If restored jobs lack their snapshots or signing keys, keep workers stopped until the corresponding backups are available.
