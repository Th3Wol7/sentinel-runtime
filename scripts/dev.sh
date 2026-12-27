#!/usr/bin/env bash
# Developer helper.  Usage: scripts/dev.sh {test|build|up}
set -euo pipefail
cd "$(dirname "$0")/.."

case "${1:-test}" in
  test)
    for d in backend/*/; do
      [ -f "$d/pyproject.toml" ] && { echo "== $d =="; ( cd "$d" && pytest -q ); }
    done
    echo "== backend/memory-parser =="; ( cd backend/memory-parser && cargo test )
    echo "== frontend =="; ( cd frontend && npm run build )
    ;;
  build)
    ( cd frontend && npm run build )
    cargo build --release --manifest-path backend/memory-parser/Cargo.toml
    ;;
  up)
    docker compose up --build
    ;;
  *)
    echo "usage: $0 {test|build|up}" >&2; exit 2 ;;
esac
