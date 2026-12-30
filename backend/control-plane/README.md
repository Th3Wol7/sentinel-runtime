# Run the Sentinel control plane

**Where do reports, agent uploads and investigation records live?** The control plane accepts captures, performs analysis, stores results and serves the dashboard API. A collector supplies workload evidence. Running the API on a host does not inventory that host.

## Choose the service

| Goal | Start with | Reason |
| --- | --- | --- |
| Inspect the computer in front of you | [Desktop launcher](../../docs/user-guide.md#inspect-this-computer) | It creates a temporary local browser session with workstation permissions. |
| Test an integration | The loopback API below | You can exercise authentication, storage and exports without a cluster. |
| Operate a shared service | [Protected pilot](../../docs/production.md) | The pilot covers TLS, synchronized feeds, isolation, backups and recovery. |

## Test a local API

Install the [analysis tools](../../docs/user-guide.md#install-the-analysis-tools). Run the server in a private terminal. Keep `agents.db` outside the repository. For this test, leave `SENTINEL_DATABASE_URL` unset.

```sh
sentinel-control --host 127.0.0.1 --port 8787 --db agents.db
```

In development, the server generates missing bootstrap and enrollment tokens and prints them at startup. Keep this output private. Without `--db` the default database lives in memory and disappears on exit. When configured, `SENTINEL_DATABASE_URL` takes precedence over the file path.

Use another terminal to check both endpoints.

```sh
curl --fail http://127.0.0.1:8787/healthz
curl --fail http://127.0.0.1:8787/readyz
```

`healthz` answers whether the service responds. `readyz` also checks the active feed. A development server can pass using sample rules. For a meaningful analysis check, [submit a capture](../../docs/api-reference.md#runtime-sbom), retrieve its report as the same user and export CycloneDX.

## Enroll an agent

Set `SENTINEL_ENROLL_TOKEN` in the agent’s private shell to the enrollment secret for this test. The CLI passes the value as an argument. Use an isolated development host. Use TLS across hosts.

```sh
sentinel-fleet enroll --server http://127.0.0.1:8787 --enroll-token "$SENTINEL_ENROLL_TOKEN" --name web-01
sentinel-fleet run --interval 30
```

Look for a recent heartbeat in **Agent Fleet**. Enrollment issues a separate identity stored in `~/.sentinel/agent.json`. To receive workload data, configure [a trusted capture directory](../../docs/user-guide.md#monitor-cooperating-workloads) or provide `--artifact`. The command above sends heartbeats only.

## Authentication and permissions

- Set `SENTINEL_ADMIN_USER` and `SENTINEL_ADMIN_PASSWORD` through the server environment for a local administrator. Sign in via the dashboard or `POST /v1/login`. Enrolled MFA accounts also supply a verification code.
- Viewers can inspect fleet data and work with their own reports. Administrators manage agents, users and keys. Check the [endpoint permissions](../../docs/api-reference.md) before choosing credentials.
- An enrollment token registers agents. An agent token belongs to one agent. The bootstrap admin token grants administrative access. Reserve it for recovery.
- A dashboard at a separate origin needs its exact origin in `SENTINEL_CORS_ORIGINS`. For LDAP and OIDC configuration see [external identity](../../docs/production.md#restrict-external-identity).
- Repeated failed logins can return 429. Respect `Retry-After`. The default limit is ten failures per source IP in 900 seconds. The settings are `SENTINEL_LOGIN_MAX_FAILURES` and `SENTINEL_LOGIN_WINDOW`.

## Follow a missing result

1. If the agent is absent, verify its server address, enrollment and local state file.
2. If heartbeats arrive without evidence, check directory permissions, target identity and whether the capture changed.
3. If an upload exists but no report appears, select **Analyze workload** or inspect the [job queue](../../docs/api-reference.md#incremental-inventory-and-queue-operations). An upload and a personal analysis are separate records.
4. If history is empty after sign-in, check the server, account and database. Reports are scoped to their owner.

Run `python -m pytest -q backend/control-plane` with [development dependencies](../../CONTRIBUTING.md#development).
