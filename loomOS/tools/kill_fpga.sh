#!/usr/bin/env bash
set -eo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../../script/env.sh"

atropos_setup_ssh_agent
sudo chmod 666 /dev/xdma*
cd "${FIRESIM_HOME}"
source sourceme-manager.sh --skip-ssh-setup
firesim kill
cp "${FIRESIM_RUNS_DIR}/sim_slot_0/uartlog" "${SCRIPT_DIR}/fpga.log"
