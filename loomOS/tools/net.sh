#!/usr/bin/env bash
set -eo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../../script/env.sh"

atropos_setup_tap_network 0

TOOLS_DIR="${FIRESIM_HOME}/tools"
INFRASETUP_DIR="${FIRESIM_HOME}/target-design/switch/$(ls "${FIRESIM_HOME}/target-design/switch/" -t | head -n 1)"

cp "${TOOLS_DIR}/switchconfig.h" "${INFRASETUP_DIR}/switchconfig.h"
cd "${INFRASETUP_DIR}"
make
cp switch switch0
scp "${INFRASETUP_DIR}/switch0" "localhost:${FIRESIM_RUNS_DIR}/switch_slot_0/switch0"
