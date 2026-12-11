#!/usr/bin/env bash
# Pull the latest ThreatWatch from GitHub and restart it. Data and settings are kept.
#   sudo bash deploy/update.sh
set -euo pipefail
cd "$(dirname "$0")/.."
git config --global --add safe.directory "$(pwd)" 2>/dev/null || true
echo "-> Fetching the latest version"
git pull --ff-only
echo "-> Rebuilding and restarting"
docker compose -f docker-compose.prod.yml up -d --build
docker image prune -f >/dev/null
echo "Updated. Your data and settings are unchanged."
