#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
unit_dir="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
mkdir -p "$unit_dir/v2x-dashboard.service.d"
install -m 644 "$script_dir/v2x-camera-tunnel.service" "$unit_dir/v2x-camera-tunnel.service"
cat > "$unit_dir/v2x-dashboard.service.d/camera-tunnel.conf" <<'EOF'
[Unit]
Wants=v2x-camera-tunnel.service
After=v2x-camera-tunnel.service
EOF
systemctl --user daemon-reload
systemctl --user enable v2x-dashboard.service
systemctl --user restart v2x-dashboard.service
echo "Camera tunnel started with the dashboard. Check: systemctl --user status v2x-camera-tunnel.service"
