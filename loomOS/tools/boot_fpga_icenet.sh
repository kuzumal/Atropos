#!/usr/bin/env bash
set -eo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../../script/env.sh"
source "${CHIPYARD_HOME}/env.sh"
source "${SCRIPT_DIR}/../../script/env.sh"
cd "${SCRIPT_DIR}"

# Use your own base
export MYBASE="${MYBASE:-threadlet.json}"

echo "---- Stage 1: Build asterinas image"
echo "---- Be sure that you have recompiled the image of asterinas in docker"
OBJCOPY="$(atropos_resolve_riscv_objcopy)"
sudo env RISCV_OBJCOPY="${OBJCOPY}" "${ASTER_HOME}/tools/build_bin.sh"

# Save and restore active FireSim runtime configuration cleanly.
CONFIG_SAVED=0
if [[ -f "${CONFIG_PATH}/config_runtime.yaml" ]]; then
    cp "${CONFIG_PATH}/config_runtime.yaml" "${CONFIG_PATH}/config_runtime.yaml.bak"
    CONFIG_SAVED=1
fi
restore_config() {
    local status=$?
    trap - EXIT
    if (( CONFIG_SAVED )) && [[ -f "${CONFIG_PATH}/config_runtime.yaml.bak" ]]; then
        cp "${CONFIG_PATH}/config_runtime.yaml.bak" "${CONFIG_PATH}/config_runtime.yaml"
    fi
    exit "${status}"
}
trap restore_config EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

atropos_render_firesim_yaml "${SCRIPT_DIR}/tmp.yaml" "${CONFIG_PATH}/config_runtime.yaml"

WORKLOAD_SRC="${LOOMOS_WORKLOAD_JSON:-${SCRIPT_DIR}/tmp.json}"
atropos_render_workload_json "${WORKLOAD_SRC}" "${FIREMARSHAL_HOME}/boards/firechip/base-workloads/${MYBASE}"

echo "---- Stage 2: Combine asterinas image with OpenSBI"
cd "${FIREMARSHAL_HOME}"
./marshal build "${MYBASE}"
./marshal install "${MYBASE}"

echo "---- Stage 3: Deliver the image and bitstream to FPGA"
atropos_setup_ssh_agent
sudo chmod 666 /dev/xdma* 2>/dev/null || true
cd "${FIRESIM_HOME}"
source sourceme-manager.sh --skip-ssh-setup
source "${SCRIPT_DIR}/../../script/env.sh"
firesim infrasetup -a "${FIRESIM_HWDB}" -r "${FIRESIM_BUILD_RECIPES}"

echo "---- Setting up ${TAP_IFACE} network interface"
atropos_setup_tap_network 1

INFRASETUP_DIR="${FIRESIM_HOME}/target-design/switch/$(ls "${FIRESIM_HOME}/target-design/switch/" -t | head -n 1)"

cp "${ASTER_HOME}/tools/switchconfig.h" "${INFRASETUP_DIR}/switchconfig.h"
cp "${ASTER_HOME}/tools/switch.cc" "${INFRASETUP_DIR}/switch.cc"
# cp "${ASTER_HOME}/tools/sshport.h" "${INFRASETUP_DIR}/sshport.h"

cd "${INFRASETUP_DIR}"
make
cp switch switch0
scp "${INFRASETUP_DIR}/switch0" "localhost:${FIRESIM_RUNS_DIR}/switch_slot_0/switch0"

echo "---- Open another terminal and enter \"screen -r fsim0\""
cd "${FIRESIM_HOME}"
firesim runworkload -a "${FIRESIM_HWDB}" -r "${FIRESIM_BUILD_RECIPES}"
