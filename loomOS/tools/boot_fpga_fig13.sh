#!/usr/bin/env bash
set -eo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../../script/internal-tools/env_fig13.sh"
source "${CHIPYARD_HOME}/env.sh"
source "${SCRIPT_DIR}/../../script/internal-tools/env_fig13.sh"
RISCV_OBJCOPY="$(command -v "${RISCV_OBJCOPY:-riscv64-unknown-elf-objcopy}")"
cd "${SCRIPT_DIR}"

# Use your own base
export MYBASE=asterinasThreadlet-base.json

echo "---- Stage 1: Build asterinas image"
echo "---- Be sure that you have recomilped the image of asterinas in docker"
sudo env RISCV_OBJCOPY="${RISCV_OBJCOPY}" "${ASTER_HOME}/tools/build_bin_fig13.sh"

# Restore the active configuration only after FireSim has finished collecting logs.
cp "${CONFIG_PATH}/config_runtime.yaml" "${CONFIG_PATH}/config_runtime_fig13.yaml.bak"
restore_config() {
    local status=$?
    trap - EXIT
    if (( status != 0 )); then "${ASTER_HOME}/eval/kill_fpga_fig13.sh" || true; fi
    cp "${CONFIG_PATH}/config_runtime_fig13.yaml.bak" "${CONFIG_PATH}/config_runtime.yaml"
    exit "${status}"
}
trap restore_config EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
atropos_render_firesim_yaml "${SCRIPT_DIR}/tmp.yaml" "${CONFIG_PATH}/config_runtime.yaml"

# Modify your tmp.json
cp "${SCRIPT_DIR}/tmp_fig13.json" "${FIREMARSHAL_HOME}/boards/firechip/base-workloads/${MYBASE}"


echo "---- Stage 2: Combile asterinas image with OpenSBI"
cd "${FIREMARSHAL_HOME}"
./marshal build "${MYBASE}"
./marshal install "${MYBASE}"



echo "---- Stage 3: Deliver the image and bitstream to FPGA"
atropos_setup_ssh_agent
sudo chmod 666 /dev/xdma*
cd "${FIRESIM_HOME}"
source sourceme-manager.sh --skip-ssh-setup
source "${SCRIPT_DIR}/../../script/internal-tools/env_fig13.sh"
cd "${FIRESIM_HOME}"
firesim infrasetup -a "${FIRESIM_HWDB}" -r "${FIRESIM_BUILD_RECIPES}"


echo "---- Setting up ${TAP_IFACE} network interface"
atropos_setup_tap_network 0

TOOLS_DIR=$FIRESIM_HOME/tools
INFRASETUP_DIR=$FIRESIM_HOME/target-design/switch/$(ls $FIRESIM_HOME/target-design/switch/ -t | head -n 1)

cp "${ASTER_HOME}/tools/switchconfig.h" "${INFRASETUP_DIR}/switchconfig.h"
cp "${ASTER_HOME}/tools/switch.cc" "${INFRASETUP_DIR}/switch.cc"
# cp $ASTER_HOME/tools/sshport.h $INFRASETUP_DIR/sshport.h

cd "${INFRASETUP_DIR}"
make
cp switch switch0
scp "${INFRASETUP_DIR}/switch0" "localhost:${FIRESIM_RUNS_DIR}/switch_slot_0/switch0"


echo "---- Open another terminal and enter \"screen -r fsim0\""
cd "${FIRESIM_HOME}"
firesim runworkload -a "${FIRESIM_HWDB}" -r "${FIRESIM_BUILD_RECIPES}"
