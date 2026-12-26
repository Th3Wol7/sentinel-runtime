# control-plane — agent fleet management

The server endpoint agents enroll with, heartbeat to, pull config from, and
upload results to. Stdlib only (`http.server` + `sqlite3` + token auth, optional
TLS) — no framework dependency.

## Run

```bash
export SENTINEL_ADMIN_TOKEN=... SENTINEL_ENROLL_TOKEN=...   # kept out of argv
export SENTINEL_CORS_ORIGINS=http://localhost:4173          # for the dashboard Fleet view
sentinel-control --db agents.db --host 0.0.0.0 --port 8787
# add --tls-cert cert.pem --tls-key key.pem for HTTPS
```

(If the tokens aren't set, it prints ephemeral ones for the session.)

## Enroll an agent

The agent client ships with the [`agent`](../agent) package:

```bash
sentinel-fleet enroll --server http://host:8787 --enroll-token "$SENTINEL_ENROLL_TOKEN" --name web-01
sentinel-fleet run --interval 30      # heartbeat + periodic scan upload
```

Enrollment stores the per-agent token in `~/.sentinel/agent.json`.

## API

| Method | Path | Auth | Purpose |
|--------|------|------|---------|
| POST | `/v1/enroll` | enroll token | auto-register, returns agent id + token |
| POST | `/v1/agents/{id}/heartbeat` | agent token | liveness; returns config + one-shot command |
| POST | `/v1/agents/{id}/results` | agent token | upload a scan |
| GET | `/v1/agents` | admin token | list agents + health |
| GET | `/v1/agents/{id}` | admin token | agent detail + recent results |
| PUT | `/v1/agents/{id}/config` | admin token | remote configuration |
| POST | `/v1/agents/{id}/upgrade` | admin token | queue an upgrade command |
| DELETE | `/v1/agents/{id}` | admin token | remove (revokes the token) |
| GET | `/healthz` | none | liveness |

## Checklist coverage (Agent Management)

Install agents · automatic registration · agent authentication (per-agent bearer
token, stored hashed) · health monitoring (healthy/stale/offline from last
heartbeat) · upgrade management (queued command) · version tracking · remote
configuration · secure communications (tokens + optional TLS) · heartbeat ·
removal (revokes token, signals the agent to deregister).

## Tests

```bash
pytest -q   # 9: registry logic + a real HTTP lifecycle driven by the agent client
```

## Known limits

- Upgrade management queues the *command* and tracks reported versions; actually
  swapping the agent binary is left to the host's package manager / image.
- SQLite + a process-wide lock: fine for thousands of agents, not a sharded
  fleet. Swap the `Store` for a real DB when you outgrow it.
- Tokens are bearer secrets — run behind TLS in production (`--tls-*` or a proxy).
