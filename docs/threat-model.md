# Threat Model

## What can a reviewer trust?

| Observation | Supported conclusion | Independent check |
| --- | --- | --- |
| Replay matches | The saved inputs reproduce the report under the checked rules | Compare the capture digest with a copy retained outside the bundle. |
| Collector has a valid identity | The service accepted credentials for that agent | Verify which workload could write the supplied capture. |
| Graph shows a source path | The analyzer found a possible route through the supplied source | Check the build revision and trace the relevant request. |
| An IP appears on a reputation list | The sampled peer matched a listed prefix | Check observation time, list freshness and the app’s intended destination. |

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
6. **Storage** isolates private reports by owner. Case workspaces and fleet captures are shared within the deployment. In development all viewers can download retained fleet captures. The protected profile restricts shared fleet and case data to administrators. Restrict local publishers and protect the database. The agent checks file identity and skips symlinks. Node and pod labels are self-reported. The update trigger cannot protect against administrative database replacement or deletion. Use one trust domain per deployment.

## Known residual risks
- Development defaults to HTTP. Use the [protected deployment](production.md) with a TLS proxy and production mode on collectors and workers.
- The assistant can still be wrong; answers ship with the exact evidence shown.
- The registry supports SQLite or PostgreSQL. Database high availability and recovery remain operator responsibilities.
- No rate/cost limiting on outbound LLM or feed calls yet.

## Plugin and MCP access

A workstation tool runs on the MCP server’s host. It can expose local evidence to its client even when no browser is open. The MCP process has a separate scan session. Treat a trusted client, the executable on PATH, configured input directories and the frontend script directory as part of the boundary.

Use a separate process per operator. Leave local, online, write and secret access disabled unless needed. The original analysis and report CLIs retain their filesystem access. The input-directory setting applies to capture uploads and artifact inspection. Review [the permission table](../plugin/README.md#operator-settings) before authorizing a client.

## Local inspection

The local browser tab can read process names, TCP peers, file paths and package metadata with the launcher's OS permissions. Run it as a regular user. Use a trusted checkout and browser profile. Treat the launch URL, browser session storage and saved captures as sensitive. Closing the tab clears its session storage in normal browsing. Stop the launcher to invalidate the key.

The temporary key travels in a URL fragment that the dashboard removes on load. Loopback, host and origin checks limit cross-site access. They cannot protect against a compromised local account or script running in the dashboard origin.

The IP list stays local. Optional OSV and NVD lookups disclose package or product identifiers to external services. Review private names before submitting. Treat executable metadata and package files as claims from the local filesystem. A matching version or IP address alone cannot establish exploitation or data theft.

Local network reputation is opt-in. The provider sees requests for two static lists. Peer addresses stay on the computer. List membership is advisory. The browser processes HAR files independently of PID snapshots and retains only a summary in component state. Origins can still contain private hostnames. Protect the input file and clear summaries after review.

Windows inventory reads uninstall registrations and runs a fixed, noninteractive Appx query without elevation. It never invokes installer repair or uninstall commands. A package record, executable resource or registry entry may be stale or forged. Scan trusted local storage under a regular account. Link checks do not protect against concurrent filesystem changes.
