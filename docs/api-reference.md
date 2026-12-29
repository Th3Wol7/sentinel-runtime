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

## Runtime SBOM

Use viewer or admin credentials. Submit multipart form data to `POST /v1/analyze` with the capture in `file`. Optional fields are `build` (CycloneDX JSON), `source` (Python source archive for static paths) and `online=1` (send package names and versions to OSV). Offline analysis uses the bundled sample rules.

~~~sh
curl --fail -H "Authorization: Bearer $TOKEN" -F file=@capture.json -F build=@build.cdx.json "$SERVER/v1/analyze"
~~~

The returned report has an `id`. List your history via `GET /v1/reports`, fetch the report via `GET /v1/reports/{id}` or request its validated CycloneDX 1.6 export at `GET /v1/reports/{id}/cyclonedx`. Download the full report for replay.

Join `inventory[].ref` to `findings[].component_ref`. Check `metadata.feed_scope`, `coverage` and `skipped_versions` before interpreting zero matches. Each new inventory row records `attribution`, `files` and `dynamic_imports`. Findings provide `observed_calls`, `priority`, `priority_reason` and `risk_breakdown`.

Check `metadata.advisory_coverage` separately from version coverage. Its values are `none`, `partial` and `submitted versions only`. The map `metadata.unchecked_packages` links component references to reasons. A rule was checked and did not apply for `no_match`. An absent rule leaves the package `unchecked`. An unavailable OSV service fails analysis. The offline matcher accepts a PEP 440 `introduced` lower bound (inclusive) and requires a `fixed` upper bound (exclusive). Local versions with a plus suffix and unsupported vendor strings remain unchecked.

New reports include `metadata.target.instance_id` and optional `started_at` and `container_id`. `metadata.timestamp` records acquisition. Old snapshots can lack this identity. An instance ID distinguishes process lifetimes and does not authenticate a process.

CommonJS snapshots carry `observation=commonjs_cache` and a `node_packages` list of names, versions and files. Submit the unmodified capture alone. Each distribution carries `ecosystem=npm` and remains unchecked. The server rejects combinations with Python observation fields, source, online lookup or a build.

With a build, `comparison` includes the original SHA-256, skipped names, file count and sorted components. Without one it is null. The importer checks the fields it consumes in CycloneDX 1.4 through 1.7 JSON. It walks nested components, compares normalized PyPI package names and exact version strings, and excludes file and non-PyPI rows. Conflicting package URL and component versions fail analysis. A comparison requires at least one PyPI component.

| Status | Interpretation |
|---|---|
| `matched` | Same package and version |
| `version_changed` | One build version differs from the runtime inventory |
| `uncertain` | Unknown version or multiple build versions for the same observed package |
| `build_only` | Missing from this inventory. Its component reference is null |
| `runtime_only` | Missing from the comparable build packages |

The comparison includes installed packages regardless of activity. A build-only row cannot establish that a dependency was removed. Only runtime inventory entries appear in the exported SBOM.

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
