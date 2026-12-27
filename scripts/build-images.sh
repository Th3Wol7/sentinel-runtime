#!/usr/bin/env bash
# Build the container images from the repo root.
set -euo pipefail
cd "$(dirname "$0")/.."
TAG="${1:-0.1.0}"

docker build -f infra/docker/Dockerfile.control   -t "sentinel-control:$TAG"   .
docker build -f infra/docker/Dockerfile.agent     -t "sentinel-agent:$TAG"     .
docker build -f infra/docker/Dockerfile.dashboard -t "sentinel-dashboard:$TAG" .
echo "Built sentinel-{control,agent,dashboard}:$TAG"
