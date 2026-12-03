#!/usr/bin/env bash
# Top-level run script for Threadlet / Atropos experiments and FPGA boot.
set -eo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/script/env.sh"

ACTION=""
FIGURE=""
FDT_ARG=""
HW_CONFIG=""

usage() {
    cat <<USAGE
Usage: $0 [OPTIONS]

Run Threadlet evaluation figures or boot LoomOS / Linux on the FireSim VCU118 FPGA.

Actions (choose one):
      --figure 7|8|10|13|all  Run figure evaluation script(s) under script/
                              ('all' runs figures 8 -> 10 -> 13 -> 7 in required order)
      --loomos                Boot LoomOS (Asterinas) on FireSim VCU118 FPGA
      --linux                 Boot Linux baseline on FireSim VCU118 FPGA
      --kill                  Stop any active FireSim FPGA simulation

Options:
      --fdt PATH|NAME         DTB for --loomos (default: threadlet.dtb)
      --hw-config NAME        Override FireSim default_hw_config in runtime YAML
  -h, --help                  Show this help message
USAGE
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --figure)
            ACTION="figure"
            FIGURE="${2:?missing value for $1}"
            shift 2
            ;;
        --loomos)
            ACTION="loomos"
            shift
            ;;
        --linux)
            ACTION="linux"
            shift
            ;;
        --kill)
            ACTION="kill"
            shift
            ;;
        --fdt)
            FDT_ARG="${2:?missing value for $1}"
            shift 2
            ;;
        --hw-config)
            HW_CONFIG="${2:?missing value for $1}"
            shift 2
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

if [[ -z "${ACTION}" ]]; then
    usage
    exit 2
fi

case "${ACTION}" in
    figure)
        case "${FIGURE}" in
            7|8|10|13)
                exec "${AE_DIR}/script/figure${FIGURE}.sh"
                ;;
            all)
                "${AE_DIR}/script/figure8.sh"
                "${AE_DIR}/script/figure10.sh"
                "${AE_DIR}/script/figure13.sh"
                "${AE_DIR}/script/figure7.sh"
                ;;
            *)
                echo "[error] invalid figure: ${FIGURE} (expected 7, 8, 10, 13, or all)" >&2
                exit 2
                ;;
        esac
        ;;
    loomos)
        ARGS=()
        [[ -n "${FDT_ARG}" ]] && ARGS+=(--fdt "${FDT_ARG}")
        [[ -n "${HW_CONFIG}" ]] && ARGS+=(--hw-config "${HW_CONFIG}")
        exec "${ASTER_HOME}/run-fpga.sh" "${ARGS[@]}"
        ;;
    linux)
        ARGS=(--mode linux)
        [[ -n "${HW_CONFIG}" ]] && ARGS+=(--hw-config "${HW_CONFIG}")
        exec "${CHIPYARD_HOME}/run-fpga.sh" "${ARGS[@]}"
        ;;
    kill)
        exec "${AE_DIR}/script/internal-tools/kill_fpga.sh"
        ;;
esac
