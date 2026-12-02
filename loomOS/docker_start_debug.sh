#!/usr/bin/env bash
# Optional SSH SOCKS proxy example (run on your local machine if needed):
# ssh -N \
#   -o ServerAliveInterval=30 \
#   -o ServerAliveCountMax=3 \
#   -R 127.0.0.1:1080 \
#   <user>@<host>

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
[[ -f "${SCRIPT_DIR}/../script/env.sh" ]] && source "${SCRIPT_DIR}/../script/env.sh"

WORKDIR="${WORKDIR:-${ASTER_HOME:-${SCRIPT_DIR}}}"
DOCKER_IMAGE="${DOCKER_IMAGE:-asterinas/threadlet:2.0}"
PROXY_URL="${PROXY_URL-socks5h://127.0.0.1:1080}"
NO_PROXY_VAL="${NO_PROXY:-localhost,127.0.0.1,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16}"

PROXY_ARGS=()
if [[ -n "${PROXY_URL}" ]]; then
    PROXY_ARGS=(
        -e "ALL_PROXY=${PROXY_URL}"
        -e "all_proxy=${PROXY_URL}"
        -e "HTTP_PROXY=${PROXY_URL}"
        -e "http_proxy=${PROXY_URL}"
        -e "HTTPS_PROXY=${PROXY_URL}"
        -e "https_proxy=${PROXY_URL}"
        -e "NO_PROXY=${NO_PROXY_VAL}"
        -e "no_proxy=${NO_PROXY_VAL}"
    )
fi

sudo docker run -it \
  --network=host \
  --privileged \
  --device=/dev/kvm \
  "${PROXY_ARGS[@]}" \
  -v "${WORKDIR}:/root/asterinas" \
  "${DOCKER_IMAGE}"
