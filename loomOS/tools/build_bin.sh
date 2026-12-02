#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../../script/env.sh"

ASTER_TARGET_PATH="${ASTER_HOME}/target/osdk"
OBJCOPY="$(atropos_resolve_riscv_objcopy)"
"${OBJCOPY}" -O binary "${ASTER_TARGET_PATH}/aster-nix-osdk-bin.qemu_elf" "${ASTER_TARGET_PATH}/aster-nix-osdk-bin.bin"
