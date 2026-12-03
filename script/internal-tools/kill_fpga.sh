#!/usr/bin/env bash
set -eo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../env.sh"

atropos_setup_ssh_agent
cd "${FIRESIM_HOME}"
source sourceme-manager.sh --skip-ssh-setup
source "${SCRIPT_DIR}/../env.sh"
firesim kill -a "${FIRESIM_HWDB}" -r "${FIRESIM_BUILD_RECIPES}"
