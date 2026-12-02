#!/usr/bin/env bash
set -eo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../env.sh"

atropos_setup_ssh_agent
cd "${FIRESIM_HOME}"
source sourceme-manager.sh --skip-ssh-setup
firesim kill
