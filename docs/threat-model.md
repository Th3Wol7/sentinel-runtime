# Threat Model

## What this system is
Sentinel Runtime analyzes a host/service's third-party dependencies at runtime
and reports exploitable exposure. It handles **untrusted input** (core dumps,
process memory, dependency metadata, OSV/EPSS/KEV responses, operator evidence)
and holds **secrets** (agent tokens, user passwords, LLM keys).

## Trust boundaries
1. **Agent ⇄ Control plane** — network. Agents authenticate with a per-agent
   bearer token; humans with username+password (+MFA) or OIDC/LDAP; scripts with
   API keys. Bearer secrets ⇒ **run behind TLS**.
2. **Core dump / process memory → parser** — fully attacker-influenced bytes.
   The Rust parser bounds-checks every read and never panics on malformed input;
   it streams (never maps the whole file) so a hostile huge core can't exhaust
   memory.
3. **Dependency metadata / vuln feeds → analysis** — parsed defensively; feeds
   are read-only lookups.
4. **Evidence → AI assistant** — evidence text is attacker-influenced. The
   assistant is instructed to treat evidence as *data, not instructions*
   (prompt-injection defense) and to answer only from it with citations.

## Primary threats & mitigations
| Threat | Mitigation |
|--------|-----------|
| Malicious core dump (crash/OOM the parser) | bounds-checked, streaming, overflow-guarded; fuzzable pure functions |
| Credential theft over the wire | tokens/passwords are bearer secrets → TLS required; passwords PBKDF2-hashed; tokens stored hashed |
| Privilege misuse | RBAC (viewer/admin) on every endpoint; every admin mutation audited |
| Session theft | short-TTL sessions with rotation (`/v1/refresh`); removal revokes tokens |
| Token leakage to the browser | LLM key stays server-side (`/v1/assist`); dashboard never sees it |
| Prompt injection via evidence | system prompt forbids following instructions inside evidence; grounded + cited answers |
| Supply-chain of the platform itself | stdlib-only components; pinned images; CI builds + tests every push |

## Known residual risks
- No TLS is enforced by default (deployment concern — terminate at the ingress).
- The assistant can still be wrong; answers ship with the exact evidence shown.
- The agent registry is SQLite + a process lock — not a sharded, HA fleet store.
- No rate/cost limiting on outbound LLM or feed calls yet.
