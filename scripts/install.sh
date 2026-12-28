#!/usr/bin/env bash
# Editable-install every Python package + the frontend deps for local development.
set -euo pipefail
cd "$(dirname "$0")/.."

PKGS=(agent reachability orchestrator vulnintel graph-engine timeline reporting runtimes assistant control-plane mcp-server)
echo "Installing Python packages (editable)…"
pip install $(printf -- '-e ./backend/%s ' "${PKGS[@]}") pytest

echo "Installing frontend deps…"
( cd frontend && npm install )

echo "Done. Build the Rust parser with: cargo build --release --manifest-path backend/memory-parser/Cargo.toml"
