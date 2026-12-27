# control-plane — agent fleet management

The server endpoint agents enroll with, heartbeat to, pull config from, and
upload results to. A Flask (WSGI) app over a `sqlite3` registry, with token auth
and optional TLS. Served by a threaded Werkzeug server; front it with a
production WSGI server (gunicorn/waitress) for scale.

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

## Authentication & RBAC

A request authenticates as a principal (username + role) via any of:

| Method | How |
|--------|-----|
| **Local account** | username + password → session token (PBKDF2-HMAC-SHA256, per-user salt) |
| **MFA (TOTP)** | local accounts may enroll a TOTP authenticator; then login also needs a 6-digit code |
| **LDAP / Active Directory** | simple bind against your directory via the vetted `ldap3` client (`SENTINEL_LDAP_URL`, `SENTINEL_LDAP_USER_DN`). Install with `pip install sentinel-control[ldap]`. Plaintext `ldap://` binds are refused — use `ldaps://` (override for test only with `SENTINEL_LDAP_ALLOW_INSECURE=1`) |
| **OAuth / OIDC** | the provider's access token, validated via its userinfo endpoint (`SENTINEL_OIDC_USERINFO_URL`); roles mapped from a group claim |
| **API key** | long-lived key for scripts (admin creates it, with a role) |
| **Bootstrap token** | `SENTINEL_ADMIN_TOKEN`, always admin, for break-glass |

RBAC: **viewer** reads the fleet; **admin** manages it and accounts. Every admin
mutation is audited. Login is brute-force throttled per source IP (default: 10
failed attempts / 15 min → `429 Too Many Requests` with `Retry-After`; tune with
`SENTINEL_LOGIN_MAX_FAILURES` / `SENTINEL_LOGIN_WINDOW`, `0` to disable).

```bash
# local admin to sign in with
SENTINEL_ADMIN_USER=admin SENTINEL_ADMIN_PASSWORD=... sentinel-control ...
# optional directory / SSO
SENTINEL_LDAP_URL=ldaps://dc.corp:636 SENTINEL_LDAP_USER_DN='{username}@corp.local' ...
SENTINEL_OIDC_USERINFO_URL=https://accounts.google.com/.../userinfo \
  SENTINEL_OIDC_ADMIN_GROUP=sentinel-admins ...
```

## API

| Method | Path | Auth | Purpose |
|--------|------|------|---------|
| POST | `/v1/login` | username + password | returns a session token + role |
| POST | `/v1/enroll` | enroll token | auto-register, returns agent id + token |
| POST | `/v1/agents/{id}/heartbeat` | agent token | liveness; returns config + one-shot command |
| POST | `/v1/agents/{id}/results` | agent token | upload a scan |
| GET | `/v1/agents` · `/v1/agents/{id}` | **viewer**+ | list / detail + results |
| PUT | `/v1/agents/{id}/config` | **admin** | remote configuration |
| POST | `/v1/agents/{id}/upgrade` | **admin** | queue an upgrade command |
| DELETE | `/v1/agents/{id}` | **admin** | remove (revokes the token) |
| POST · GET | `/v1/users` | **admin** | create / list operators |
| PUT · DELETE | `/v1/users/{name}` (`/password`) | **admin** | reset password / delete |
| GET | `/v1/audit` | **admin** | recent admin actions |
| GET | `/v1/search` | **viewer**+ | search evidence (process/library/CVE/package/address/container) |
| POST | `/v1/evidence` | **admin** | ingest evidence (findings, timeline, ...) |
| POST · GET | `/v1/notes` | **viewer**+ | add / list investigation notes |
| GET | `/v1/cases/{id}/export` | **viewer**+ | export a case's evidence + notes |
| POST | `/v1/assist` | **viewer**+ | evidence-grounded AI answer (server-side key) |
| GET | `/healthz` | none | liveness |

Agent scans are auto-indexed as searchable evidence. Push the rest with
`sentinel-ingest` (maps findings → CVE/package, timeline events → process/library,
components → package, then `POST /v1/evidence/batch`):

```bash
sentinel-ingest --server http://host:8787 --token "$ADMIN" --case inc1 \
  --findings findings.json --events events.json --components comps.json
```

`/v1/assist` runs the [assistant](../assistant) server-side using `SENTINEL_AI_*`
env (503 if unconfigured), so the LLM key never reaches the browser.

## Checklist coverage (Agent Management)

Install agents · automatic registration · agent authentication (per-agent bearer
token, stored hashed) · health monitoring (healthy/stale/offline from last
heartbeat) · upgrade management (queued command) · version tracking · remote
configuration · secure communications (tokens + optional TLS) · heartbeat ·
removal (revokes token, signals the agent to deregister).

## Tests

```bash
pytest -q   # 31: registry, accounts/RBAC/sessions/audit, TOTP MFA, API keys,
            # LDAP simple-bind (mock directory), OIDC (mock userinfo), and a real
            # HTTP lifecycle driven by the agent client + login + role enforcement
```

## Known limits

- Upgrade management queues the *command* and tracks reported versions; actually
  swapping the agent binary is left to the host's package manager / image.
- SQLite + a process-wide lock: fine for thousands of agents, not a sharded
  fleet. Swap the `Store` for a real DB when you outgrow it.
- Tokens are bearer secrets — run behind TLS in production (`--tls-*` or a proxy).
