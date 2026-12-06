#!/usr/bin/env bash
# Host-side read-only HTTP file server for LoomOS `download_from_host.sh`.
# Binds to the FPGA TAP interface IP (172.16.0.1:18080 by default) so LoomOS can
# pull freshly cross-compiled binaries directly without rebuilding initramfs or rebooting.
set -euo pipefail

PORT="${HOST_PORT:-18080}"
ROOT_DIR="${1:-/}"

# Prefer binding strictly to tap0 IP (172.16.0.1) if tap0 is up; otherwise 0.0.0.0.
if [[ -n "${HOST_BIND:-}" ]]; then
    BIND="${HOST_BIND}"
elif ip -4 addr show dev "${TAP_IFACE:-tap0}" 2>/dev/null | grep -q "172\.16\.0\.1/"; then
    BIND="172.16.0.1"
else
    BIND="0.0.0.0"
fi

echo "[host_file_server] Serving '${ROOT_DIR}' on http://${BIND}:${PORT}"
echo "[host_file_server] In LoomOS, run: download_from_host.sh /path/to/src /path/to/dst"
exec python3 -m http.server "${PORT}" --bind "${BIND}" --directory "${ROOT_DIR}"
