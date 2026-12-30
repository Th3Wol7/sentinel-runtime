# Contributing

Start with a question you can turn into a test. For example, if an app appears twice, record its publisher, version and two registration sources. Show that the fix groups identical registrations and still keeps different versions separate.

## Ground rules
- **Every change ships with tests and green CI.** No feature is "done" until it's
  covered and the full pipeline passes.
- Prefer the **standard library**; add a dependency only when it genuinely earns
  its place (and never for a few lines).
- Keep the change small and focused, finish every part it touches (callers,
  tests, docs), nothing speculative.

## Repository layout
```
backend/    Python packages + the Rust memory-parser (one dir per component)
frontend/   React/Vite dashboard
infra/      Docker images + Helm chart
docs/       Architecture, API, security, guides
scripts/    install / dev / build helpers
.github/    CI workflows, templates, CODEOWNERS
```

## Development

Start in a clean checkout on a branch from `main`. Use Python 3.12, Node.js with npm and a Rust toolchain. The following commands assume a POSIX shell. The install script installs editable Python packages and frontend dependencies.

```sh
python -m venv .dev
. .dev/bin/activate
bash scripts/install.sh
python -m pip install -e "./backend/control-plane[dev]"
```

## Choose tests that can catch the regression

| Change | Start with | Why |
| --- | --- | --- |
| Collection or attribution | `python -m pytest -q backend/agent` | Check imports, versions and ownership. |
| Analysis, API or workstation | `python -m pytest -q backend/control-plane` | Check the evidence and the service response. |
| Plugin or MCP | `python -m pytest -q backend/mcp-server` | Exercise discovery, permissions, exports and a temporary API. |
| Dashboard | `cd frontend`, then `node --test tests/reports.test.mjs` on Node 26 and `npm run build` | Test data handling and compile the UI. |
| Native recovery | `cd backend/memory-parser`, then `cargo test --locked` and `cargo test --locked --features yara` | Check the default parser and the optional rule engine. |

Run `bash scripts/dev.sh test` at the root for the Python package suites, default Rust tests and frontend build. The [CI workflow](.github/workflows/ci.yml) also runs separate checks for collectors, the dashboard tests, YARA, native captures, images and deployments. A successful helper run covers only its listed steps.

For a new evidence claim, include a positive example, a nearby case that must remain unconfirmed and an input with missing metadata. [Replay the validation sample](sentinel-validation/README.md) if the change touches report structure. Never submit a real customer capture as a fixture.

## Pull requests
1. Branch off `main`.
2. Add/extend tests; run the relevant suites locally.
3. Update docs/READMEs for any user-facing change.
4. Keep commits focused; write a clear description (use the PR template).
5. CI must be green.

## Code style
- Python: match the surrounding style; type hints on public functions.
- Rust: `cargo fmt`; no warnings.
- TypeScript: the project's design tokens in `frontend/src/styles`.

## Reporting bugs / requesting features
Use the issue templates. Security issues: see [SECURITY.md](SECURITY.md), do not
open a public issue.
