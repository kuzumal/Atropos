#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../../script/env.sh"

TARGET_DIR="${ASTER_HOME}/target/osdk"
OBJCOPY="$(atropos_resolve_riscv_objcopy)"
"${OBJCOPY}" -O binary "${TARGET_DIR}/aster-nix-osdk-bin.qemu_elf" "${TARGET_DIR}/aster-nix-osdk-bin.bin"
