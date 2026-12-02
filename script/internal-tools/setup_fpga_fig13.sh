#!/bin/bash


# *** This script is for running Linux ***
# *** If you want to run LoomOS, refer to the $Threadlet-HOME/loomOS/eval ***

set -eo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/env_fig13.sh"
if [[ "${FIG13_BASELINES:-0}" == 1 ]]; then
    for binary in "${BENCHMARK_HOME}/mutex-userspace/build/argobots_fig13" "${BENCHMARK_HOME}/mcs-b/build/mcs_b_fig13"; do
        [[ -x "${binary}" ]] || { echo "missing baseline: ${binary}" >&2; exit 1; }
    done
    for workers in 4 8 16 32; do
        [[ -f "${BENCHMARK_HOME}/mutex/build/mutex_${workers}.ko" ]] || exit 1
    done
fi
[[ -f "${FPGA_IMG}" ]] || { echo "missing image: ${FPGA_IMG}" >&2; exit 1; }
atropos_setup_ssh_agent
sudo chmod 666 /dev/xdma*
cd "${FIRESIM_HOME}"
source sourceme-manager.sh --skip-ssh-setup
source "${SCRIPT_DIR}/env_fig13.sh"
MOUNTED=0
CONFIG_SAVED=0
cleanup() {
    local status=$?
    trap - EXIT
    if (( MOUNTED )); then sudo umount "${MOUNTPOINT}" || true; fi
    if (( CONFIG_SAVED )); then
        if (( status != 0 )); then "${SCRIPT_DIR}/kill_fpga_fig13.sh" || true; fi
        cp "${SCRIPT_DIR}/config_runtime_fig13.yaml.cp" "${CONFIG_PATH}/config_runtime.yaml"
    fi
    exit "${status}"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Linux configuration
cp "${CONFIG_PATH}/config_runtime.yaml" "${SCRIPT_DIR}/config_runtime_fig13.yaml.cp"
CONFIG_SAVED=1
atropos_render_firesim_yaml "${SCRIPT_DIR}/linux.yaml" "${CONFIG_PATH}/config_runtime.yaml"

# Stage the guest runners and freshly built baselines.
GUEST_STAGE_DIR="${MOUNTPOINT}${GUEST_AE_DIR}"
mkdir -p "${MOUNTPOINT}"
sudo mount "${FPGA_IMG}" "${MOUNTPOINT}"
MOUNTED=1
sudo mkdir -p "${GUEST_STAGE_DIR}/tool"
sudo cp "${BENCHMARK_HOME}/mutex/fpga_fig13.sh" \
    "${BENCHMARK_HOME}/mutex-userspace/fpga_argobots_fig13.sh" \
    "${BENCHMARK_HOME}/mcs-b/fpga_mcs_b.sh" \
    "${GUEST_STAGE_DIR}/tool/"
for benchmark in mutex mutex-userspace mcs-b; do
    case "${benchmark}" in
        mutex) files=("${BENCHMARK_HOME}/mutex/build/"*.ko) ;;
        mutex-userspace) files=("${BENCHMARK_HOME}/mutex-userspace/build/argobots_fig13") ;;
        mcs-b) files=("${BENCHMARK_HOME}/mcs-b/build/mcs_b_fig13") ;;
    esac
    for file in "${files[@]}"; do
        if [[ -f "${file}" ]]; then
            sudo mkdir -p "${GUEST_STAGE_DIR}/${benchmark}"
            sudo cp "${file}" "${GUEST_STAGE_DIR}/${benchmark}/"
        fi
    done
done
sudo umount "${MOUNTPOINT}"
MOUNTED=0

# sync with fpga
cd "${FIRESIM_HOME}"
firesim infrasetup -a "${FIRESIM_HWDB}" -r "${FIRESIM_BUILD_RECIPES}"

# Setup the network for fpga
atropos_setup_tap_network 0

TOOLS_DIR=$FIRESIM_HOME/tools
INFRASETUP_DIR=$FIRESIM_HOME/target-design/switch/$(ls $FIRESIM_HOME/target-design/switch/ -t | head -n 1)

cp "${TOOLS_DIR}/switchconfig.h" "${INFRASETUP_DIR}/switchconfig.h"
cd "${INFRASETUP_DIR}"
make
cp switch switch0
scp "${INFRASETUP_DIR}/switch0" "localhost:${FIRESIM_RUNS_DIR}/switch_slot_0/switch0"

# This step is for fpga setup
cd "${FIRESIM_HOME}"
firesim runworkload -a "${FIRESIM_HWDB}" -r "${FIRESIM_BUILD_RECIPES}"
