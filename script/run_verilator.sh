#!/usr/bin/env bash
# Verilator hardware verification runner for Rocket-Chip (Atropos / Threadlet).
# Runs the 8-slot Segment Isolation test suite, official riscv-tests ISA suites,
# or arbitrary RISC-V ELF binaries on the Chipyard Verilator simulator.
set -eo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/env.sh"

# Default configuration
CONFIG="RocketConfig"
SUITE="segment"
BINARY=""
REBUILD=0
DEBUG_SIM=0
VERBOSE=0
VCD_PATH=""
MAX_CYCLES=1000000
JOBS=2
LOG_DIR=""

usage() {
    cat <<USAGE
Usage: $0 [OPTIONS]

Build (if needed) and run Rocket-Chip hardware correctness tests on Verilator.

Test selection:
      --suite NAME          Test suite to run (default: segment):
                              segment    - 9-test 8-slot segment isolation & spill table suite
                              isa-quick  - Curated 16-test RV64IMAFD + VM + M/S riscv-tests sanity suite
                              isa        - Full 0-RVC RV64IMAFD + VM + M/S riscv-tests ISA suite
                              all        - Run both 'segment' and 'isa-quick'
      --binary PATH         Run a single RISC-V ELF binary on Verilator

Simulator options:
      --config NAME         Chipyard Rocket config name (default: RocketConfig)
      --rebuild             Force rebuild of the Verilator simulator before running
      --debug               Use/build waveform-capable (-debug) Verilator simulator
      --vcd PATH            Dump VCD/FST waveform to PATH (implies --debug)
      --verbose             Enable per-cycle instruction commit trace (+verbose)
      --max-cycles N        Max simulation cycles per test (default: 1000000)
  -j, --jobs N              Parallel Verilator test jobs for ISA suites (default: 2)
      --log-dir DIR         Directory for per-test logs
  -h, --help                Show this help message

Examples:
  $0                                    # Run 9-test segment isolation hardware suite
  $0 --suite all                        # Run segment isolation + 16-test RISC-V ISA sanity suite
  $0 --suite isa -j 4                   # Run full RV64IMAFD ISA regression suite
  $0 --binary path/to/test.riscv        # Run a custom ELF binary
  $0 --rebuild --config RocketConfig    # Rebuild Verilator simulator and run default suite
USAGE
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --suite)
            SUITE="${2:?missing value for $1}"
            shift 2
            ;;
        --binary)
            BINARY="${2:?missing value for $1}"
            SUITE="binary"
            shift 2
            ;;
        --config)
            CONFIG="${2:?missing value for $1}"
            shift 2
            ;;
        --rebuild)
            REBUILD=1
            shift
            ;;
        --debug)
            DEBUG_SIM=1
            shift
            ;;
        --vcd)
            VCD_PATH="${2:?missing value for $1}"
            DEBUG_SIM=1
            shift 2
            ;;
        --verbose)
            VERBOSE=1
            shift
            ;;
        --max-cycles)
            MAX_CYCLES="${2:?missing value for $1}"
            shift 2
            ;;
        -j|--jobs)
            JOBS="${2:?missing value for $1}"
            shift 2
            ;;
        --log-dir)
            LOG_DIR="${2:?missing value for $1}"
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

# Configure Chipyard conda-env toolchain paths without requiring interactive conda init
CONDA_ENV="${CHIPYARD_HOME}/.conda-env"
if [[ -d "${CONDA_ENV}" ]]; then
    export CONDA_PREFIX="${CONDA_ENV}"
    export PATH="${CONDA_ENV}/bin:${CONDA_ENV}/riscv-tools/bin:${PATH}"
    export RISCV="${CONDA_ENV}/riscv-tools"
    export JAVA_HOME="${CONDA_ENV}"
    export LD_LIBRARY_PATH="${CONDA_ENV}/lib:${CONDA_ENV}/riscv-tools/lib:${LD_LIBRARY_PATH:-}"
fi

VERILATOR_DIR="${CHIPYARD_HOME}/sims/verilator"
SIM_BIN="${VERILATOR_DIR}/simulator-chipyard.harness-${CONFIG}"
MAKE_TARGET="default"
if (( DEBUG_SIM )); then
    SIM_BIN="${SIM_BIN}-debug"
    MAKE_TARGET="debug"
fi

if [[ -z "${LOG_DIR}" ]]; then
    LOG_DIR="${VERILATOR_DIR}/output/verilator-tests-${CONFIG}"
fi
mkdir -p "${LOG_DIR}"

# Build simulator if missing or --rebuild requested
if (( REBUILD )) || [[ ! -x "${SIM_BIN}" ]]; then
    echo "[verilator] Building ${SIM_BIN} (CONFIG=${CONFIG}, target=${MAKE_TARGET})..."
    BUILD_JOBS="${JOBS}"
    if (( BUILD_JOBS < 4 )); then
        BUILD_JOBS=4
    fi
    make -C "${VERILATOR_DIR}" CONFIG="${CONFIG}" "${MAKE_TARGET}" -j"${BUILD_JOBS}"
fi

[[ -x "${SIM_BIN}" ]] || { echo "[error] simulator binary not found: ${SIM_BIN}" >&2; exit 1; }

ISA_DIR="${CONDA_ENV}/riscv-tools/riscv64-unknown-elf/share/riscv-tests/isa"
SEG_TEST_DIR="${CHIPYARD_HOME}/tests/segment_isolation"
SEG_TEST_BIN="${SEG_TEST_DIR}/segment_test.riscv"

run_one_binary() {
    local name="$1"
    local elf="$2"
    local show_stdout="$3"
    local log_file="${LOG_DIR}/${name}.log"

    if [[ ! -f "${elf}" ]]; then
        echo "[FAIL] ${name}: binary not found (${elf})"
        return 1
    fi

    local sim_args=(+permissive "+loadmem=${elf}" "+max-cycles=${MAX_CYCLES}")
    if (( VERBOSE )); then
        sim_args+=(+verbose)
    fi
    if [[ -n "${VCD_PATH}" ]]; then
        sim_args+=("+vcdfile=${VCD_PATH}")
    fi
    sim_args+=(+permissive-off "${elf}")

    local t0 t1 elapsed rc=0
    t0="$(date +%s)"
    if (( show_stdout )); then
        "${SIM_BIN}" "${sim_args[@]}" 2>&1 | tee "${log_file}" || rc=$?
    else
        "${SIM_BIN}" "${sim_args[@]}" >"${log_file}" 2>&1 || rc=$?
    fi
    t1="$(date +%s)"
    elapsed=$((t1 - t0))

    if (( rc == 0 )) && ! grep -q '\*\*\* FAILED \*\*\*' "${log_file}"; then
        printf "  [PASS] %-30s (%ds)\n" "${name}" "${elapsed}"
        return 0
    else
        printf "  [FAIL] %-30s (%ds, rc=%d) -> %s\n" "${name}" "${elapsed}" "${rc}" "${log_file}"
        tail -n 12 "${log_file}" | sed 's/^/         /'
        return 1
    fi
}

has_rvc_insns() {
    local elf="$1"
    local objdump_bin
    objdump_bin="$(command -v riscv64-unknown-elf-objdump || true)"
    if [[ -z "${objdump_bin}" ]]; then
        return 1
    fi
    # Check if the ELF header flags mark RVC (bit 0x1)
    local flags
    flags="$(riscv64-unknown-elf-readelf -h "${elf}" 2>/dev/null | awk '/Flags:/ {print $2}' | tr -d ',')"
    if [[ -n "${flags}" ]] && (( (flags & 1) != 0 )); then
        return 0
    fi
    return 1
}

run_segment_suite() {
    echo "================================================================================"
    echo " [Verilator] Building & Running 8-Slot Segment Isolation Suite (${CONFIG})"
    echo "================================================================================"
    make -C "${SEG_TEST_DIR}" all
    run_one_binary "segment_test" "${SEG_TEST_BIN}" 1
}

run_isa_list() {
    local label="$1"
    shift
    local tests=("$@")
    local total="${#tests[@]}"
    local passed=0
    local failed=0
    local skipped=0

    echo "================================================================================"
    echo " [Verilator] Running ${label} (${total} tests, jobs=${JOBS}, config=${CONFIG})"
    echo "================================================================================"

    local status_dir
    status_dir="$(mktemp -d)"
    trap 'rm -rf "${status_dir}"' RETURN

    local active=0
    local idx=0
    for elf in "${tests[@]}"; do
        local name
        name="$(basename "${elf}")"
        if has_rvc_insns "${elf}"; then
            printf "  [SKIP] %-30s (contains RVC; core has useCompressed=false)\n" "${name}"
            skipped=$((skipped + 1))
            continue
        fi
        idx=$((idx + 1))
        (
            if run_one_binary "${name}" "${elf}" 0; then
                echo "PASS" > "${status_dir}/${idx}.status"
            else
                echo "FAIL" > "${status_dir}/${idx}.status"
            fi
        ) &
        active=$((active + 1))
        if (( active >= JOBS )); then
            wait -n || true
            active=$((active - 1))
        fi
    done
    wait || true

    for f in "${status_dir}"/*.status; do
        [[ -f "$f" ]] || continue
        if [[ "$(cat "$f")" == "PASS" ]]; then
            passed=$((passed + 1))
        else
            failed=$((failed + 1))
        fi
    done

    echo "--------------------------------------------------------------------------------"
    echo " ${label} Summary: ${passed} passed, ${failed} failed, ${skipped} skipped (logs: ${LOG_DIR})"
    echo "--------------------------------------------------------------------------------"
    (( failed == 0 ))
}

collect_isa_quick() {
    local names=(
        rv64ui-p-add
        rv64ui-p-ld_st
        rv64ui-p-fence_i
        rv64ui-p-jalr
        rv64ui-v-add
        rv64ui-v-ld_st
        rv64um-p-mul
        rv64um-p-div
        rv64ua-p-amoswap_d
        rv64ua-p-lrsc
        rv64uf-p-fadd
        rv64ud-p-fadd
        rv64si-p-sbreak
        rv64si-p-dirty
        rv64mi-p-csr
        rv64mi-p-scall
    )
    local out=()
    for n in "${names[@]}"; do
        if [[ -f "${ISA_DIR}/${n}" ]]; then
            out+=("${ISA_DIR}/${n}")
        fi
    done
    printf '%s\n' "${out[@]}"
}

collect_isa_full() {
    local patterns=(
        "rv64ui-p-*"
        "rv64ui-v-*"
        "rv64um-p-*"
        "rv64ua-p-*"
        "rv64uf-p-*"
        "rv64ud-p-*"
        "rv64si-p-*"
        "rv64mi-p-*"
    )
    local out=()
    for pat in "${patterns[@]}"; do
        for f in ${ISA_DIR}/${pat}; do
            [[ -f "$f" ]] || continue
            [[ "$f" == *.dump ]] && continue
            # Skip known misaligned-access / non-applicable tests if needed
            local bn
            bn="$(basename "$f")"
            case "${bn}" in
                rv64ui-p-ma_data|rv64ui-v-ma_data|rv64mi-p-ld-misaligned|rv64mi-p-lw-misaligned|rv64mi-p-lh-misaligned|rv64mi-p-sd-misaligned|rv64mi-p-sw-misaligned|rv64mi-p-sh-misaligned)
                    continue
                    ;;
            esac
            out+=("$f")
        done
    done
    printf '%s\n' "${out[@]}"
}

OVERALL_RC=0
case "${SUITE}" in
    segment)
        run_segment_suite || OVERALL_RC=1
        ;;
    isa-quick)
        mapfile -t ISA_TESTS < <(collect_isa_quick)
        run_isa_list "RISC-V ISA Quick Sanity Suite" "${ISA_TESTS[@]}" || OVERALL_RC=1
        ;;
    isa)
        mapfile -t ISA_TESTS < <(collect_isa_full)
        run_isa_list "RISC-V Full RV64IMAFD ISA Suite" "${ISA_TESTS[@]}" || OVERALL_RC=1
        ;;
    all)
        run_segment_suite || OVERALL_RC=1
        mapfile -t ISA_TESTS < <(collect_isa_quick)
        run_isa_list "RISC-V ISA Quick Sanity Suite" "${ISA_TESTS[@]}" || OVERALL_RC=1
        ;;
    binary)
        echo "================================================================================"
        echo " [Verilator] Running Custom Binary: ${BINARY} (${CONFIG})"
        echo "================================================================================"
        run_one_binary "$(basename "${BINARY}")" "${BINARY}" 1 || OVERALL_RC=1
        ;;
    *)
        echo "[error] unknown suite: ${SUITE} (expected: segment, isa-quick, isa, all)" >&2
        exit 2
        ;;
esac

exit "${OVERALL_RC}"
