#!/usr/bin/env bash
# Build a self-contained, air-gapped install bundle: Python wheels, the Rust
# parser binary, the built dashboard, the Helm chart, and an offline vuln feed,
# plus an installer that runs with no network. The Python packages are
# stdlib-only, so their wheels install with --no-index.
#
#   scripts/bundle-offline.sh            # -> dist/sentinel-runtime-offline-<ver>.tar.gz
set -euo pipefail
cd "$(dirname "$0")/.."

PKGS=(agent reachability orchestrator vulnintel graph-engine timeline reporting runtimes assistant control-plane)
VER="$(git describe --tags --always 2>/dev/null || echo dev)"
STAGE="$(mktemp -d)"
OUT="dist"
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$OUT" "$STAGE/wheels" "$STAGE/bin" "$STAGE/dashboard" "$STAGE/helm" "$STAGE/feeds"

echo "[1/5] Building Python wheels…"
pip wheel --no-deps -w "$STAGE/wheels" $(printf './backend/%s ' "${PKGS[@]}")

echo "[2/5] Building Rust parser (release)…"
cargo build --release --manifest-path backend/memory-parser/Cargo.toml
cp backend/memory-parser/target/release/sentinel-memory-parser "$STAGE/bin/"

echo "[3/5] Building dashboard…"
( cd frontend && npm install && npm run build )
cp -r frontend/dist/. "$STAGE/dashboard/"

echo "[4/5] Bundling chart + offline vuln feed…"
cp -r infra/helm/. "$STAGE/helm/"
cp backend/agent/sentinel_agent/data/vulns.sample.json "$STAGE/feeds/vulns.offline.json"

echo "[5/5] Writing installer…"
cat > "$STAGE/install-offline.sh" <<'INSTALL'
#!/usr/bin/env bash
# Install Sentinel Runtime from this bundle with no network access.
set -euo pipefail
cd "$(dirname "$0")"
echo "Installing Python packages from bundled wheels (offline)…"
pip install --no-index --find-links ./wheels sentinel-agent sentinel-reach \
    sentinel-orchestrator sentinel-vulnintel sentinel-graph sentinel-timeline \
    sentinel-report sentinel-runtimes sentinel-assistant sentinel-control
install -m 0755 bin/sentinel-memory-parser "${PREFIX:-/usr/local}/bin/" 2>/dev/null \
    || echo "Parser binary at: $(pwd)/bin/sentinel-memory-parser (set PREFIX or copy manually)"
echo
echo "Installed. Offline vuln feed:  $(pwd)/feeds/vulns.offline.json"
echo "Dashboard static files:        $(pwd)/dashboard"
echo "Helm chart:                    $(pwd)/helm"
echo "Analyse offline, e.g.:  sentinel-agent scan --feed $(pwd)/feeds/vulns.offline.json"
INSTALL
chmod +x "$STAGE/install-offline.sh"

TARBALL="$OUT/sentinel-runtime-offline-$VER.tar.gz"
tar -czf "$TARBALL" -C "$STAGE" .
echo
echo "Bundle: $TARBALL"
echo "Install on the target with:  tar -xzf $(basename "$TARBALL") && ./install-offline.sh"
