# Contributing

Thanks for helping improve Sentinel Runtime.

## Ground rules
- **Every change ships with tests and green CI.** No feature is "done" until it's
  covered and the full pipeline passes.
- Prefer the **standard library**; add a dependency only when it genuinely earns
  its place (and never for a few lines).
- Keep the change small and focused — finish every part it touches (callers,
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
```bash
scripts/install.sh      # editable-install all Python packages + frontend deps
scripts/dev.sh test     # run every test suite
```
Per component: `cd backend/<name> && pytest -q`;
`cd backend/memory-parser && cargo test`; `cd frontend && npm run build`.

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
Use the issue templates. Security issues: see [SECURITY.md](SECURITY.md) — do not
open a public issue.
