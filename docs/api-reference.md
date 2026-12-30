# Control-Plane API Reference

## Choose an endpoint

| Question | Request | What to retain |
| --- | --- | --- |
| Can the service analyze a capture? | `GET /healthz` then `GET /readyz` | The response status and any feed error |
| What ran in this capture? | `POST /v1/analyze` | The returned report ID and original upload |
| What changed? | `GET /v1/reports/{before}/compare/{after}` | Both report IDs and evidence hashes |
| What should an SBOM consumer import? | `GET /v1/reports/{id}/cyclonedx` | The validated document and its associated report |
| Which agent supplied a capture? | `GET /v1/agents/{id}/captures/{capture_id}` | Original bytes and the agent’s acquisition context |

For a local development server set `SERVER` to `http://127.0.0.1:8787`. For a remote server use its trusted HTTPS origin. Set `TOKEN` to the caller’s bearer credential in a private shell. Examples use a POSIX shell. Requests use JSON unless a route specifies another format. An admin can also use viewer endpoints. Browser clients on a separate origin need `SENTINEL_CORS_ORIGINS`.

## Local browser session

The [desktop launcher](user-guide.md#inspect-this-computer) registers these JSON POST routes only for a loopback browser session with the dashboard and local dependencies installed. The hosted control plane does not serve them. Each request requires the exact launch host and origin, a loopback client and the temporary bearer key from the launched tab. Account and fleet tokens do not grant local access.

| Route | Request and result |
|---|---|
| `/v1/local/processes` | Send `{}` or a `watch` string with one IP per line. Returns visible processes, start times, established TCP peers, wildcard listeners and network availability. Set `reputation` to true for local DROP checks. An empty `sources` array means unavailable. Listed peers include `listed` with the matching prefix and record ID. |
| `/v1/local/installed` | Windows only. Send `{}` for ungrouped `apps` and `warnings`. Each registration includes source, key, name, version, publisher, `kind` (Desktop, Application, Bundle, Framework or Resource) and `running`. Each process match includes `pid`, `started`, `executable` (file name) and `method`. An empty array means no confirmed match. |
| `/v1/local/installed-scan` | Windows only. Send `{"action":"start"}`, `{"action":"status"}` or `{"action":"stop"}`. Only a start with `"online":true` enables NVD. One active job per launcher. Responses contain state, started, online, done, warnings, guidance and running-first rows with product, publisher, version, registration count, process evidence, action, reason, CPE and CVE IDs. Processed includes unchecked products. |
| `/v1/local/capture` | Send the numeric `pid` and the unchanged `started` string from the snapshot. Returns a raw capture and analysis. A stale or inaccessible target returns HTTP 409. |
| `/v1/local/scan` | Set `action` to `start`, `status` or `cancel`. Start opens a native directory picker. HTTP requests cannot select a path. |
| `/v1/local/advisories` | Send `ids` for up to 100 non-Windows packages from the current scan. Returns OSV advisory IDs by package ID. |
| `/v1/local/nvd` | Send product `name` and `version` for catalog candidates or a confirmed `cpe` for CVE IDs. Check `partial` before interpreting results. |

## Auth
| Method | Path | Auth | Body / notes |
|--------|------|------|------|
| POST | `/v1/login` | none | `{username, password, code?}` → `{token, role}` (401 `mfa_required` if MFA) |
| POST | `/v1/refresh` | session | rotates the token → `{token}` |
| POST | `/v1/mfa/setup` · `/v1/mfa/enable` · `/v1/mfa/disable` | viewer | TOTP enrollment |
| POST · GET | `/v1/users` | admin | create / list operators |
| PUT | `/v1/users/{name}/password` | admin | Set a new password |
| DELETE | `/v1/users/{name}` | admin | Delete the account |
| POST · GET · DELETE | `/v1/apikeys`(`/{id}`) | admin | long-lived keys |

## Runtime SBOM

Use viewer or admin credentials. Submit multipart form data to `POST /v1/analyze` with the capture in `file`. Optional fields are `build` (CycloneDX or SPDX 2.3 JSON with PyPI package URLs), `source` (Python source archive for static paths) and `online=1` (send package names and versions to OSV and CVE IDs to FIRST, then check CISA KEV). Offline analysis uses the active synchronized snapshot. Development stores without a snapshot fall back to sample rules. Production rejects `online=1`. See [feed setup](production.md#synchronize-vulnerability-intelligence-first).

~~~sh
curl --fail -H "Authorization: Bearer $TOKEN" -F file=@capture.json -F build=@build.cdx.json "$SERVER/v1/analyze"
~~~

The returned report has an `id`. List your history via `GET /v1/reports`, fetch the report via `GET /v1/reports/{id}` or request its validated CycloneDX 1.6 export at `GET /v1/reports/{id}/cyclonedx`. Keep the original capture and matching inputs with the full report for replay. Use the returned ID as `REPORT_ID`.

~~~sh
curl --fail -H "Authorization: Bearer $TOKEN" "$SERVER/v1/reports/$REPORT_ID" -o report.json
curl --fail -H "Authorization: Bearer $TOKEN" "$SERVER/v1/reports/$REPORT_ID/cyclonedx" -o runtime.cdx.json
~~~

`DELETE /v1/reports/{id}` deletes an owned report. Save any required evidence first. An absent report or one belonging to another user returns 404.

Join `inventory[].ref` to `findings[].component_ref`. Check `metadata.feed_scope`, `coverage` and `skipped_versions` before interpreting zero matches. Each new inventory row records `attribution`, `files` and `dynamic_imports`. Findings provide `observed_calls`, `priority`, `priority_reason` and `risk_breakdown`.

Engine 2.4 includes `graph.nodes` and `graph.edges` in each new analysis. Use `component_ref` to join inventory and `finding_id` to join findings. Each relationship gives the capture SHA-256 in `artifact`, a JSON pointer into the full report in `evidence_source`, an `observed` flag and a confidence rating. For example, `/findings/0/observed_calls` points to the first finding's recorded calls. Replay the report with the original bytes to verify it. A graph export alone cannot establish provenance.

Online findings retain advisory URLs, per-CVE EPSS values and KEV matches under `intelligence`. Check `kev` for unknown status before interpreting an empty list. The original matching records are in `metadata.matched_rules`.

Check `metadata.advisory_coverage` separately from version coverage. Its values are `none`, `partial` and `submitted versions only`. The map `metadata.unchecked_packages` links component references to reasons. A rule was checked and did not apply for `no_match`. An absent rule leaves the package `unchecked`. An unavailable OSV service fails analysis. The offline matcher accepts a PEP 440 `introduced` lower bound (inclusive) and requires a `fixed` upper bound (exclusive). Local versions with a plus suffix and unsupported vendor strings remain unchecked.

New reports include `metadata.target.instance_id` and optional `started_at` and `container_id`. `metadata.timestamp` records acquisition. Old snapshots can lack this identity. An instance ID distinguishes process lifetimes and does not authenticate a process.

For agent policy, workload history, owner-scoped comparisons and queued analysis see [runtime operations](operations.md). Java captures use `java_packages`. A unique embedded Maven identifier allows exact-version lookup in a synchronized snapshot.

CommonJS snapshots carry `observation=commonjs_cache` and a `node_packages` list of names, versions and files. Submit the unmodified capture alone. Each distribution carries `ecosystem=npm`. File loader metadata distinguishes CommonJS and ES modules. Ruby and PHP use `runtime_packages` with `ruby_loaded_features` and `php_included_files` respectively. The server rejects combinations with Python observation fields, source, online lookup or a build.

With a build, `comparison` includes the original SHA-256, skipped names, file count and sorted components. Without one it is null. The importer checks the fields it consumes in CycloneDX 1.4 through 1.7 JSON. It also reads SPDX 2.3 package external references of type `purl`. It walks nested CycloneDX components, compares normalized PyPI package names and exact version strings, and excludes file and non-PyPI rows. Conflicting package URL and component versions fail analysis. A comparison requires at least one PyPI component.

| Status | Interpretation |
|---|---|
| `matched` | Same package and version |
| `version_changed` | One build version differs from the runtime inventory |
| `uncertain` | Unknown version or multiple build versions for the same observed package |
| `build_only` | Missing from this inventory. Its component reference is null |
| `runtime_only` | Missing from the comparable build packages |

The comparison includes installed packages regardless of activity. A build-only row cannot establish that a dependency was removed. Only runtime inventory entries appear in the exported SBOM.

## Fleet

The Fleet and Investigation tables list development permissions. In production, user requests under `/v1/agents`, `/v1/search`, `/v1/notes`, `/v1/cases` and `/v1/assist` require admin access. Agents still authenticate their own heartbeat and result uploads with their agent token.

| Method | Path | Auth | Result |
|--------|------|------|---|
| GET | `/v1/enroll-info` | admin | Retrieve the enrollment secret. Keep the response private. |
| POST | `/v1/enroll` | enroll token | agent registration |
| POST | `/v1/agents/{id}/heartbeat` · `/results` | agent token | liveness / scan upload |
| GET | `/v1/agents` · `/v1/agents/{id}` | viewer | list / detail with the 20 most recent results. Append `?summary=1` to omit snapshots |
| GET | `/v1/agents/{id}/captures/{capture_id}` | viewer | original UTF-8 bytes for a result with a capture ID |
| GET | `/v1/agents/{id}/timeline` | viewer | Retained workload captures ordered by capture time |
| POST | `/v1/agents/{id}/captures/{capture_id}/jobs` | viewer | Send an empty request. HTTP 202 returns the job `id`. |
| GET | `/v1/jobs/{job}` | viewer, owner only | Poll `status` and use `report_id` to retrieve the completed analysis. |
| PUT | `/v1/agents/{id}/config` | admin | Replace collection policy. See [policy fields](operations.md#control-collection-and-upgrades). |
| POST | `/v1/agents/{id}/upgrade` | admin | Queue a version request for the agent |
| DELETE | `/v1/agents/{id}` | admin | Remove the agent and revoke its access |

## Investigation

| Method | Path | Auth | Result |
|--------|------|------|---|
| GET | `/v1/search?q=&kind=&case=` | viewer | evidence search |
| POST | `/v1/evidence` · `/v1/evidence/batch` | admin | ingest |
| POST · GET | `/v1/notes` (`?case=`) | viewer | add / list notes |
| GET | `/v1/cases/{id}/export` | viewer | evidence + notes bundle |
| POST | `/v1/assist` | viewer | `{question, case?}` → grounded answer + citations |
| GET | `/v1/audit` | admin | recent admin actions |

## Interpret errors

| Status | What to check |
| --- | --- |
| 400 | Inspect the request shape. Keep incompatible runtime fields out of a capture. |
| 401 or 403 | Check the credential type, role and session. A browser launch key cannot act as a fleet token. |
| 404 | Verify the resource ID, server and owner before assuming data loss. |
| 409 | Refresh the process identity or check whether a job is still eligible for retry. |
| 422 | For SBOM export, check that the report has inventory and passes validation. |
| 429 | Follow the sign-in retry interval. |
| 503 | Check readiness, active feed age and analysis capacity before retrying. |

## Health and feed status

| Method | Path | What it tells you |
| --- | --- | --- |
| GET | `/healthz` | The service responds. Expect `{"ok":true}`. |
| GET | `/readyz` | The service can select its current feed. An expired production feed can leave health green and readiness unavailable. |
| GET | `/v1/feeds` | Feed status for the dashboard. Production requires admin access. Check the report’s own coverage before interpreting a finding. |

Errors use an `error` field. Fleet and ingestion clients call the server. Local commands such as `sentinel verify` read the supplied files without a server.

## Incremental inventory and queue operations

- A repeated upload of identical capture JSON to `POST /v1/agents/<id>/results` reuses the stored result ID for that agent while the deduplication record exists. Keep the original bytes on retries. Agents still send full snapshots.
- Administrators can read `GET /v1/agents/<id>/captures/<capture>/inventory`. Omit `from` to initialize the inventory. For subsequent reads pass `?from=<prior capture ID>`. Both captures must exist for this agent and identify the same target and process instance in increasing timestamp order. Check that `baseline` equals the previous `artifact` digest. Remove keys in `removed`, replace or add each `upsert` by `ref`, verify `total` and save the new digest. Fetch a full inventory after a mismatch or expired baseline.
- Administrators can read `GET /v1/queue` for worker and job health. After correcting the failure, the job owner can call `POST /v1/jobs/<job>/retry` (administrator rights required in production). Expect HTTP 202 for a requeued job or 409 when no owned job qualifies. Poll the existing job ID.

## Local computer review

`POST /v1/local/review` accepts a JSON object with an `action` of `start`, `status` or `stop`. It requires the launcher's loopback origin, host and temporary bearer token. Starting during a scan returns the current job. A subsequent start replaces a terminal report. Status returns Ready, Scanning, Stopped, Finished or Incomplete. Stop is cooperative. Wait for terminal status before saving a final copy. There is no HTTP installation endpoint.

Results use process rows, first and last sightings, TCP coverage counters, version sources, priority reasons and advisory candidates. An empty list with zero covered samples is unknown. See the [workstation evidence guide](workstation.md).
