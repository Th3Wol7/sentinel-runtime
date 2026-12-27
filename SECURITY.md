# Security Policy

## Reporting a vulnerability
Please **do not** open a public issue for security vulnerabilities. Instead, use
GitHub's private vulnerability reporting (Security → *Report a vulnerability*) on
this repository. Include affected component, version/commit, impact, and
reproduction steps. We aim to acknowledge within 72 hours.

## Supported versions
This project is pre-1.0; security fixes land on `main`.

## Security model
Sentinel Runtime handles untrusted input (core dumps, process memory, dependency
metadata, operator evidence) and holds secrets (agent tokens, user passwords, LLM
keys). See [`docs/threat-model.md`](docs/threat-model.md) for trust boundaries and
mitigations.

### Operator responsibilities
- **Terminate TLS** in front of the control plane — tokens and passwords are
  bearer secrets.
- Keep `SENTINEL_*` secrets in `.env`/a secret manager, never in version control
  (`.env` is git-ignored; see `.env.example`).
- Scope `SENTINEL_CORS_ORIGINS` to your dashboard origin (not `*`).
- The AI assistant key stays server-side; it is never sent to the browser.

### Built-in protections
- Passwords: PBKDF2-HMAC-SHA256 with per-user salt. Tokens stored hashed.
- RBAC on every endpoint; every admin mutation is audited.
- The Rust core parser bounds-checks all reads and streams large cores (no OOM).
- The assistant is grounded in evidence, cites sources, and ignores instructions
  embedded in evidence (prompt-injection defense).
