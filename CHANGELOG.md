# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/); this project is pre-1.0.

## [Unreleased]
### Changed
- Reorganized the repository into `backend/`, `frontend/`, `infra/`, `docs/`, and
  `scripts/` with standard open-source governance files.

### Added
- **Acquisition & recovery:** Rust memory-parser (streaming, multi-threaded,
  resumable), CPython `sys.modules` recovery from cores, multi-runtime discovery
  (Go/Java/.NET/Node).
- **Analysis:** static + runtime reachability, reflection/API-endpoint detection,
  multi-ecosystem CVE correlation with EPSS/KEV/advisories/PoC/maturity, runtime
  risk engine with host context and business criticality.
- **Platform:** control plane (enrollment, RBAC, MFA, API keys, LDAP/OIDC, audit,
  session refresh), agent fleet, incident investigation (search + notes),
  evidence-grounded AI assistant, attack graph, timeline, reporting.
- **UX/Deploy:** React dashboard (analysis, fleet, investigate), Docker images,
  Docker Compose, Helm chart (kind-verified: PVC durability, upgrade, ingress).
