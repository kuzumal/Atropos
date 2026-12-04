#!/usr/bin/env bash
# Top-level run script for Threadlet / Atropos experiments and FPGA boot.
set -eo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/script/env.sh"

ACTION=""
FIGURE=""
FDT_ARG=""
HW_CONFIG=""
VERILATOR_ARGS=()

usage() {
    cat <<USAGE
Usage: $0 [OPTIONS]

Run Threadlet evaluation figures, Verilator RTL verification, or boot LoomOS / Linux on the FireSim VCU118 FPGA.

Actions (choose one):
      --figure 7|8|10|13|all  Run figure evaluation script(s) under script/
                              ('all' runs figures 8 -> 10 -> 13 -> 7 in required order)
      --loomos                Boot LoomOS (Asterinas) on FireSim VCU118 FPGA
      --linux                 Boot Linux baseline on FireSim VCU118 FPGA
      --verilator             Run Rocket-Chip RTL correctness tests on Verilator
      --kill                  Stop any active FireSim FPGA simulation

FPGA Options:
      --fdt PATH|NAME         DTB for --loomos (default: threadlet.dtb)
      --hw-config NAME        Override FireSim default_hw_config in runtime YAML

Verilator Options (used with --verilator):
      --suite NAME            segment | isa-quick | isa | all (default: segment)
      --binary PATH           Run a single RISC-V ELF binary on Verilator
      --config NAME           Chipyard config name (default: RocketConfig)
      --rebuild               Force rebuild of the Verilator simulator
      --debug                 Use waveform-enabled (-debug) Verilator simulator
      --vcd PATH              Dump VCD waveform to PATH (implies --debug)
      --verbose               Print per-cycle instruction commit trace
      --max-cycles N          Max simulation cycles per test (default: 1000000)
  -j, --jobs N                Parallel jobs for Verilator ISA suites (default: 2)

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
        --verilator)
            ACTION="verilator"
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
        --suite|--binary|--config|--vcd|--max-cycles|-j|--jobs|--log-dir)
            VERILATOR_ARGS+=("$1" "${2:?missing value for $1}")
            shift 2
            ;;
        --rebuild|--debug|--verbose)
            VERILATOR_ARGS+=("$1")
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
    verilator)
        exec "${AE_DIR}/script/run_verilator.sh" "${VERILATOR_ARGS[@]}"
        ;;
    kill)
        exec "${AE_DIR}/script/internal-tools/kill_fpga.sh"
        ;;
esac
