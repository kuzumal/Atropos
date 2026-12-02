#!/usr/bin/env bash
set -eo pipefail

# *** This script is for running Linux ***
# *** If you want to run LoomOS, refer to ${ASTER_HOME}/eval ***

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../env.sh"

[[ -f "${FPGA_IMG}" ]] || { echo "[error] missing image: ${FPGA_IMG}" >&2; exit 1; }

atropos_setup_ssh_agent
sudo chmod 666 /dev/xdma*
cd "${FIRESIM_HOME}"
source sourceme-manager.sh --skip-ssh-setup
source "${SCRIPT_DIR}/../env.sh"

MOUNTED=0
CONFIG_SAVED=0
cleanup() {
    local status=$?
    trap - EXIT
    if (( MOUNTED )); then sudo umount "${MOUNTPOINT}" || true; fi
    if (( CONFIG_SAVED )) && [[ -f "${SCRIPT_DIR}/config_runtime.yaml.cp" ]]; then
        cp "${SCRIPT_DIR}/config_runtime.yaml.cp" "${CONFIG_PATH}/config_runtime.yaml"
    fi
    exit "${status}"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Linux configuration
if [[ -f "${CONFIG_PATH}/config_runtime.yaml" ]]; then
    cp "${CONFIG_PATH}/config_runtime.yaml" "${SCRIPT_DIR}/config_runtime.yaml.cp"
    CONFIG_SAVED=1
fi
atropos_render_firesim_yaml "${SCRIPT_DIR}/linux.yaml" "${CONFIG_PATH}/config_runtime.yaml"

# Preparing the img running on fpga-os
GUEST_STAGE_DIR="${MOUNTPOINT}${GUEST_AE_DIR}"
mkdir -p "${MOUNTPOINT}"
sudo mount "${FPGA_IMG}" "${MOUNTPOINT}"
MOUNTED=1
sudo mkdir -p "${GUEST_STAGE_DIR}" "${GUEST_STAGE_DIR}/tool"

# Copy tool scripts to fpga
FPGA_BENCH_SCRIPT="${SCRIPT_DIR}"
sudo cp "${FPGA_BENCH_SCRIPT}"/fpga* "${GUEST_STAGE_DIR}/tool/"

# Copy all the benchmarks to fpga
sudo mkdir -p "${GUEST_STAGE_DIR}/mutex"
sudo cp "${BENCHMARK_HOME}/mutex/build/"* "${GUEST_STAGE_DIR}/mutex/"

sudo mkdir -p "${GUEST_STAGE_DIR}/task_over"
sudo cp "${BENCHMARK_HOME}/task_over/build/"* "${GUEST_STAGE_DIR}/task_over/"

sudo mkdir -p "${GUEST_STAGE_DIR}/ipi"
sudo cp "${BENCHMARK_HOME}/ipi/ipi.ko" "${GUEST_STAGE_DIR}/ipi/"

sudo mkdir -p "${GUEST_STAGE_DIR}/interrupt"
sudo cp "${BENCHMARK_HOME}/interrupt/build/"* "${GUEST_STAGE_DIR}/interrupt/"

sudo mkdir -p "${GUEST_STAGE_DIR}/network"
sudo cp "${BENCHMARK_HOME}/network/"*.ko "${GUEST_STAGE_DIR}/network/"

sudo umount "${MOUNTPOINT}"
MOUNTED=0

# sync with fpga
cd "${FIRESIM_HOME}"
firesim infrasetup -a "${FIRESIM_HWDB}" -r "${FIRESIM_BUILD_RECIPES}"

# Setup the network for fpga
atropos_setup_tap_network 0

TOOLS_DIR="${FIRESIM_HOME}/tools"
INFRASETUP_DIR="${FIRESIM_HOME}/target-design/switch/$(ls "${FIRESIM_HOME}/target-design/switch/" -t | head -n 1)"

cp "${TOOLS_DIR}/switchconfig.h" "${INFRASETUP_DIR}/switchconfig.h"
cd "${INFRASETUP_DIR}"
make
cp switch switch0
scp "${INFRASETUP_DIR}/switch0" "localhost:${FIRESIM_RUNS_DIR}/switch_slot_0/switch0"

# This step is for fpga setup
cd "${FIRESIM_HOME}"
firesim runworkload -a "${FIRESIM_HWDB}" -r "${FIRESIM_BUILD_RECIPES}"
