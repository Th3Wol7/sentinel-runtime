# Control-Plane API Reference

Base: `http(s)://<host>:8787`. JSON in/out. Auth is a bearer token unless noted;
roles: **viewer** < **admin**. CORS for the dashboard via `SENTINEL_CORS_ORIGINS`.

## Auth
| Method | Path | Auth | Body / notes |
|--------|------|------|------|
| POST | `/v1/login` | none | `{username, password, code?}` → `{token, role}` (401 `mfa_required` if MFA) |
| POST | `/v1/refresh` | session | rotates the token → `{token}` |
| POST | `/v1/mfa/setup` · `/v1/mfa/enable` · `/v1/mfa/disable` | viewer | TOTP enrollment |
| POST · GET | `/v1/users` | admin | create / list operators |
| PUT · DELETE | `/v1/users/{name}` (`/password`) | admin | reset / delete |
| POST · GET · DELETE | `/v1/apikeys`(`/{id}`) | admin | long-lived keys |

## Fleet
| Method | Path | Auth | |
|--------|------|------|--|
| POST | `/v1/enroll` | enroll token | agent registration |
| POST | `/v1/agents/{id}/heartbeat` · `/results` | agent token | liveness / scan upload |
| GET | `/v1/agents` · `/v1/agents/{id}` | viewer | list / detail |
| PUT · POST · DELETE | `/v1/agents/{id}/config` · `/upgrade` · (delete) | admin | manage |

## Investigation
| Method | Path | Auth | |
|--------|------|------|--|
| GET | `/v1/search?q=&kind=&case=` | viewer | evidence search |
| POST | `/v1/evidence` · `/v1/evidence/batch` | admin | ingest |
| POST · GET | `/v1/notes` (`?case=`) | viewer | add / list notes |
| GET | `/v1/cases/{id}/export` | viewer | evidence + notes bundle |
| POST | `/v1/assist` | viewer | `{question, case?}` → grounded answer + citations |
| GET | `/v1/audit` | admin | recent admin actions |

## Misc
| GET | `/healthz` | none | `{ok:true}` |

Error shape: `{"error": "..."}` with the appropriate status (401 unauth, 403
forbidden, 404 not found, 503 assistant unconfigured). All CLIs (`sentinel-*`)
wrap these endpoints.
