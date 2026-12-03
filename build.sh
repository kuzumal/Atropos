#!/usr/bin/env bash
# Top-level build script for Threadlet / Atropos.
# Builds the LoomOS (Asterinas) OS image, the Rocket-Chip VCU118 bitstream,
# and/or the baseline benchmarks.
set -eo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/script/env.sh"

BUILD_OS=0
BUILD_BITSTREAM=0
BUILD_BENCHMARKS=0
RECIPE=""
FDT_ARG=""
RUSTFLAGS_ARG=""
EXTRA_OS_ARGS=()

usage() {
    cat <<USAGE
Usage: $0 [OPTIONS]

Build Threadlet components from the repository root.
With no target flags specified, builds both the LoomOS OS image and the Rocket-Chip bitstream (--all).

Targets:
      --all                 Build both LoomOS OS image and Rocket-Chip bitstream (default)
      --os                  Build LoomOS (Asterinas) RISC-V kernel, DTBs, and FireMarshal image
      --bitstream           Build Threadlet Rocket-Chip FireSim VCU118 bitstream
      --benchmarks          Build baseline Linux kernel/userspace benchmarks

Options:
  -r, --recipe NAME         Bitstream build recipe (default: threadlet)
      --fdt PATH|NAME       Device tree DTB for LoomOS image (default: threadlet.dtb)
      --rustflags FLAGS     RUSTFLAGS for LoomOS kernel build
      --skip-kernel         Skip Docker kernel compilation during --os (repackage only)
  -h, --help                Show this help message
USAGE
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --all)
            BUILD_OS=1
            BUILD_BITSTREAM=1
            shift
            ;;
        --os)
            BUILD_OS=1
            shift
            ;;
        --bitstream)
            BUILD_BITSTREAM=1
            shift
            ;;
        --benchmarks)
            BUILD_BENCHMARKS=1
            shift
            ;;
        -r|--recipe)
            RECIPE="${2:?missing value for $1}"
            shift 2
            ;;
        --fdt)
            FDT_ARG="${2:?missing value for $1}"
            shift 2
            ;;
        --rustflags)
            RUSTFLAGS_ARG="${2:?missing value for $1}"
            shift 2
            ;;
        --skip-kernel)
            EXTRA_OS_ARGS+=(--skip-kernel)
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

if (( ! BUILD_OS && ! BUILD_BITSTREAM && ! BUILD_BENCHMARKS )); then
    BUILD_OS=1
    BUILD_BITSTREAM=1
fi

if (( BUILD_OS )); then
    OS_ARGS=("${EXTRA_OS_ARGS[@]}")
    [[ -n "${FDT_ARG}" ]] && OS_ARGS+=(--fdt "${FDT_ARG}")
    [[ -n "${RUSTFLAGS_ARG}" ]] && OS_ARGS+=(--rustflags "${RUSTFLAGS_ARG}")
    "${ASTER_HOME}/build-image.sh" "${OS_ARGS[@]}"
fi

if (( BUILD_BENCHMARKS )); then
    echo "=== Building baseline benchmarks ==="
    set +u
    source "${CHIPYARD_HOME}/env.sh"
    source "${SCRIPT_DIR}/script/env.sh"
    (cd "${BENCHMARK_HOME}/task_over" && ./build.sh)
    (cd "${BENCHMARK_HOME}/interrupt" && ./build.sh)
    (cd "${BENCHMARK_HOME}/mutex" && ./build_fig13.sh)
    "${BENCHMARK_HOME}/mutex-userspace/build.sh"
    "${BENCHMARK_HOME}/mcs-b/build.sh"
fi

if (( BUILD_BITSTREAM )); then
    BIT_ARGS=()
    [[ -n "${RECIPE}" ]] && BIT_ARGS+=(--recipe "${RECIPE}")
    "${CHIPYARD_HOME}/build-bitstream.sh" "${BIT_ARGS[@]}"
fi
