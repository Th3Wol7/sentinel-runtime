# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/); this project is pre-1.0.

## [Unreleased]

### What changes for users

- [Scan all](docs/user-guide.md#review-windows-registrations) groups Windows records by product, publisher and version. It checks running apps first, keeps unchecked versions visible and offers optional live lookups. The existing [computer scan](docs/workstation.md) remains the choice for connections.
- [Plugin workflows](plugin/README.md) now include workstation scans, authenticated reports, investigation, shared artifact exports and fleet operations. Configure permissions in the server environment before using these tools.
- [Report imports and exports](docs/user-guide.md#report-compatibility) distinguish a full inventory from a list of findings. Keep the target capture for replay.


### Changed
- Reorganized the repository into `backend/`, `frontend/`, `infra/`, `docs/`, and
  `scripts/` with standard open-source governance files.

### Added
- Compare retained inventories, deduplicate repeated captures, monitor workers, retry failed jobs and expire old records on an opt-in schedule.
- Verify locally approved agent installations and rollbacks. Restrict OIDC identities by issuer, tenant and group.
- Capture Node ES modules, RubyGems and Composer files. Synchronize npm and Maven advisories and compare SPDX 2.3 Python builds.
- Check EC2 resource identity and submit replayed CycloneDX inventories to Dependency-Track.
- Review Windows registrations, local network reputation and redacted HTTP archive summaries in **This computer**.
- Discover Maven, NuGet, Composer and Windows executable metadata in folder scans.
- Launch the local dashboard with `python start.py` or **Start Sentinel.cmd** on Windows.
- Inspect running processes, TCP peers and mapped libraries in **This computer**.
  Review Windows product CVEs through NVD and installed Python and npm packages through OSV on request.
- **Acquisition & recovery:** Rust memory-parser (streaming, multi-threaded,
  resumable), CPython `sys.modules` recovery from cores, multi-runtime discovery
  (Go/Java/.NET/Node).
- **Analysis:** static + runtime reachability, reflection/API-endpoint detection,
  multi-ecosystem CVE correlation with EPSS/KEV/advisories/PoC/maturity, runtime
  risk engine with host context and business criticality.
- **Forensics:** memory anomaly detection (injected/RWX executable memory,
  reflective loads, suspicious backing), IOC and signature scanning (optional
  yara-x engine), module integrity against a known-good SHA-256 set,
  relocation-aware inline-hook detection (ELF cores, PE minidumps), Volatility 3
  evidence normalization, and a confidence-scored compromise verdict with an
  evidence chain.
- **Platform:** control plane (enrollment, RBAC, MFA, API keys, LDAP/OIDC, audit,
  session refresh), agent fleet, incident investigation (search + notes),
  evidence-grounded AI assistant, attack graph, timeline, reporting.
- **UX/Deploy:** React + Fluent UI dashboard (left-rail navigation, dark-first
  design, cross-entity search, sortable/expandable grids, process-tree timeline,
  Memory Forensics compromise view), Docker images, Docker Compose, Helm chart
  (kind-verified: PVC durability, upgrade, ingress).
