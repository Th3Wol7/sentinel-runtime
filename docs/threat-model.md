# Threat Model

## What this system is
Sentinel Runtime analyzes a host/service's third-party dependencies at runtime
and reports evidence and prioritization signals. It handles **untrusted input** (core dumps,
process memory, dependency metadata, OSV/EPSS/KEV responses, operator evidence)
and holds **secrets** (agent tokens, user passwords, LLM keys).

## Trust boundaries
1. **Agent ⇄ Control plane**, network. Agents authenticate with a per-agent
   bearer token; humans with username+password (+MFA) or OIDC/LDAP; scripts with
   API keys. Bearer secrets ⇒ **run behind TLS**.
2. **Artifacts and archives** can contain sensitive or malformed data. Restrict upload access, isolate processing and bound resources at deployment. The HTTP handler buffers files. Minidumps can require substantial memory.
3. **Source identity** is asserted by the collector. Digests support comparison with independently retained data. A party able to replace all inputs and hashes can create a different consistent report. Retain original bytes and external checksums separately with acquisition time and access records.
4. **External services** receive package identifiers during online matching and selected records during configured assistant use. Obtain authorization before sending sensitive data. For independent verification prefer a frozen offline feed. Online replay checks the stored responses and cannot authenticate the provider.
5. **Investigation records** may include untrusted claims. Assistant responses display selected record fields and valid local references. Model prose is discarded. A record confirms what was recorded, not that its contents are true.
6. **Storage** isolates private reports by owner. Case workspaces and fleet captures are shared within the deployment. All viewers can download retained fleet captures. Restrict local publishers and protect the database. The agent checks file identity and skips symlinks. Node and pod labels are self-reported. The update trigger cannot protect against administrative database replacement or deletion. Use one trust domain per deployment.

## Known residual risks
- No TLS is enforced by default (deployment concern, terminate at the ingress).
- The assistant can still be wrong; answers ship with the exact evidence shown.
- The agent registry is SQLite + a process lock, not a sharded, HA fleet store.
- No rate/cost limiting on outbound LLM or feed calls yet.
