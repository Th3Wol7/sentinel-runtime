#!/usr/bin/env bash
# Build the dashboard and bundle it into the control-plane package so a plain
# `python -m pip install -r requirements.txt` ships a working UI for `sentinel-up`.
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
echo "done. Now: python -m pip install -r requirements.txt && sentinel-up"
