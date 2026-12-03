#!/usr/bin/env bash
# Deploy or stop a FireSim VCU118 FPGA workload from ~/Atropos/chipyard.
set -eo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../script/env.sh"

MODE="loomos"
FDT_ARG=""
HW_CONFIG=""
DO_KILL=0

usage() {
    cat <<USAGE
Usage: $0 [OPTIONS]

Launch or stop a FireSim FPGA workload.

Options:
      --mode loomos|linux   Target OS to boot on FPGA (default: loomos)
      --fdt PATH|NAME       DTB for LoomOS (default: threadlet.dtb)
      --hw-config NAME      Override FireSim default_hw_config in runtime YAML
      --kill                Stop the active FireSim FPGA simulation
  -h, --help                Show this help message
USAGE
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --mode)
            MODE="${2:?missing value for $1}"
            shift 2
            ;;
        --fdt)
            FDT_ARG="${2:?missing value for $1}"
            shift 2
            ;;
        --hw-config)
            HW_CONFIG="${2:?missing value for $1}"
            shift 2
            ;;
        --kill)
            DO_KILL=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "[error] unknown option: $1 (use --help for usage)" >&2
            exit 2
            ;;
    esac
done

if (( DO_KILL )); then
    exec "${AE_DIR}/script/internal-tools/kill_fpga.sh"
fi

if [[ -n "${HW_CONFIG}" ]]; then
    export FIRESIM_HW_CONFIG="${HW_CONFIG}"
fi

case "${MODE}" in
    loomos)
        ARGS=()
        [[ -n "${FDT_ARG}" ]] && ARGS+=(--fdt "${FDT_ARG}")
        [[ -n "${HW_CONFIG}" ]] && ARGS+=(--hw-config "${HW_CONFIG}")
        exec "${ASTER_HOME}/run-fpga.sh" "${ARGS[@]}"
        ;;
    linux)
        exec "${AE_DIR}/script/internal-tools/setup_fpga.sh"
        ;;
    *)
        echo "[error] unsupported mode: ${MODE} (expected loomos or linux)" >&2
        exit 2
        ;;
esac
