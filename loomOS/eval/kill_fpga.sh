#!/usr/bin/env bash
set -eo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../../script/env.sh"

atropos_setup_ssh_agent
sudo chmod 666 /dev/xdma*
cd "${FIRESIM_HOME}"
source sourceme-manager.sh --skip-ssh-setup
source "${SCRIPT_DIR}/../../script/env.sh"
firesim kill -a "${FIRESIM_HWDB}" -r "${FIRESIM_BUILD_RECIPES}"
cp "${FIRESIM_RUNS_DIR}/sim_slot_0/uartlog" "${SCRIPT_DIR}/fpga.log"
