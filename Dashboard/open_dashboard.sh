#!/usr/bin/env bash
set -euo pipefail

DASH_URL="http://127.0.0.1:8080"
systemctl --user start v2x-dashboard.service v2x-camera-tunnel.service

for _ in $(seq 1 40); do
  if curl --silent --fail "$DASH_URL/api/state" >/dev/null 2>&1; then
    xdg-open "$DASH_URL" >/dev/null 2>&1 &
    exit 0
  fi
  sleep 0.25
done

echo "Dashboard service did not become ready. Check: systemctl --user status v2x-dashboard.service"
exit 1
