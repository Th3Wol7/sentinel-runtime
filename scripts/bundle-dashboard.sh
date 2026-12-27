#!/usr/bin/env bash
# Build the dashboard and bundle it into the control-plane package so a plain
# `pip install ./backend/control-plane` ships a working UI for `sentinel-up`.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "building dashboard…"
npm --prefix frontend ci
npm --prefix frontend run build

dest="backend/control-plane/sentinel_control/_dashboard"
echo "bundling into $dest"
rm -rf "$dest"
mkdir -p "$dest"
cp -r frontend/dist/* "$dest/"
echo "done. Now: pip install ./backend/control-plane && sentinel-up"
