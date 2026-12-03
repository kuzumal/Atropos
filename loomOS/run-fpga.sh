#!/usr/bin/env bash
# Deploy or stop LoomOS (Asterinas) on a FireSim VCU118 FPGA.
set -eo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../script/env.sh"

FDT_ARG="threadlet.dtb"
HW_CONFIG=""
DO_KILL=0

usage() {
    cat <<USAGE
Usage: $0 [OPTIONS]

Boot or stop LoomOS on FireSim VCU118 FPGA.

Options:
      --fdt PATH|NAME       DTB path or filename under loomOS/tools/
                            (default: ${FDT_ARG})
      --hw-config NAME      Override default_hw_config in tmp.yaml
      --kill                Stop the active FireSim FPGA simulation
  -h, --help                Show this help message
USAGE
}

while [[ $# -gt 0 ]]; do
    case "$1" in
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
    exec "${ASTER_HOME}/eval/kill_fpga.sh"
fi

if [[ "${FDT_ARG}" == /* ]]; then
    FDT_PATH="${FDT_ARG}"
else
    FDT_PATH="${ASTER_HOME}/tools/${FDT_ARG}"
fi

WORKLOAD_JSON="${ASTER_HOME}/tools/tmp_run.json"
atropos_render_workload_json "${ASTER_HOME}/tools/tmp.json" "${WORKLOAD_JSON}" "${FDT_PATH}"

export LOOMOS_WORKLOAD_JSON="${WORKLOAD_JSON}"
if [[ -n "${HW_CONFIG}" ]]; then
    export FIRESIM_HW_CONFIG="${HW_CONFIG}"
fi

exec "${ASTER_HOME}/tools/boot_fpga_icenet.sh"
