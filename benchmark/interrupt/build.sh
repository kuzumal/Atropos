#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../../script/env.sh"
cd "${SCRIPT_DIR}"

set +eu
source "${CHIPYARD_HOME}/env.sh"
set -euo pipefail
source "${SCRIPT_DIR}/../../script/env.sh"

mkdir -p build
riscv64-unknown-linux-gnu-gcc ./interrupt.c -o interrupt
make LINUXSRC="${LINUXSRC}"
cp interrupt build/
cp sys_interrupt_helper.ko build/
