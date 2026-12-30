# Security Policy

## Reporting a vulnerability
Please **do not** open a public issue for security vulnerabilities. Instead, use
GitHub's private vulnerability reporting (Security → *Report a vulnerability*) on
this repository. Include affected component, version/commit, impact, and
reproduction steps. We aim to acknowledge within 72 hours.

## What belongs in a private report?

Use a small synthetic input that demonstrates the problem. Describe the permissions required, which boundary failed and the smallest observable effect. For example, if a report becomes visible to another account, label them account A and account B and record the request methods and status codes.

Keep real captures, raw HAR files, process dumps, session URLs, access tokens, private addresses and customer names out of the report. If a credential was exposed, revoke it through the appropriate service and review its use.

## Supported versions
This project is pre-1.0; security fixes land on `main`.

## Security model
Sentinel Runtime handles untrusted input (core dumps, process memory, dependency
metadata, operator evidence) and holds secrets (agent tokens, user passwords, LLM
keys). See [`docs/threat-model.md`](docs/threat-model.md) for trust boundaries and
mitigations.

### Operator responsibilities
- **Terminate TLS** in front of the control plane, tokens and passwords are
  bearer secrets.
- Keep `SENTINEL_*` secrets in `.env`/a secret manager, never in version control
  (`.env` is git-ignored; see `.env.example`).
- Scope `SENTINEL_CORS_ORIGINS` to your dashboard origin (not `*`).
- The AI assistant key stays server-side; it is never sent to the browser.

### Check the boundary before trusting the result

| Boundary | What to verify |
| --- | --- |
| Workstation | Use the launcher’s original browser tab. Stop the launcher to invalidate local access. Review online lookup disclosures before scanning private software. |
| Fleet | Use separate enrollment, agent and operator credentials. Check report ownership with a second test account. |
| Artifacts | Analyze untrusted files in a restricted environment. Preserve originals independently. A replay match alone cannot authenticate the collector. |
| Assistant and plugins | Review provider access to evidence and the [MCP permissions](plugin/README.md#operator-settings). Verify returned citations against the underlying records. |
| Recovery | Restore into an isolated environment and verify a known report before depending on backups. |

See the [protected pilot guide](docs/production.md) for concrete checks.
