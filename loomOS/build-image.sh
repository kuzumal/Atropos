#!/usr/bin/env bash
# Build the Asterinas / LoomOS RISC-V kernel, compile DTBs, convert to raw .bin,
# and package the OpenSBI-wrapped FireMarshal workload image.
set -eo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../script/env.sh"

FDT_ARG="threadlet.dtb"
WORKLOAD="${LOOMOS_WORKLOAD:-threadlet.json}"
RUSTFLAGS_VAL="${RUSTFLAGS:---cfg mcs_hw_log -C target-feature=-c}"
SKIP_KERNEL=0
NO_DOCKER=0
NO_MARSHAL=0

usage() {
    cat <<USAGE
Usage: $0 [OPTIONS]

Build the LoomOS (Asterinas) RISC-V kernel, DTBs, and FireMarshal FPGA image.

Options:
      --fdt PATH|NAME       DTB path or filename under loomOS/tools/
                            (default: ${FDT_ARG})
      --workload NAME       FireMarshal workload JSON filename
                            (default: ${WORKLOAD})
      --rustflags FLAGS     RUSTFLAGS for LoomOS kernel build
                            (default: "${RUSTFLAGS_VAL}")
      --skip-kernel         Skip kernel build; repackage existing .qemu_elf
      --no-docker           Run build-os.sh directly without Docker
      --no-marshal          Build kernel (.qemu_elf/.bin) and DTBs only; skip FireMarshal
  -h, --help                Show this help message
USAGE
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --fdt)
            FDT_ARG="${2:?missing value for $1}"
            shift 2
            ;;
        --workload)
            WORKLOAD="${2:?missing value for $1}"
            shift 2
            ;;
        --rustflags)
            RUSTFLAGS_VAL="${2:?missing value for $1}"
            shift 2
            ;;
        --skip-kernel)
            SKIP_KERNEL=1
            shift
            ;;
        --no-docker)
            NO_DOCKER=1
            shift
            ;;
        --no-marshal)
            NO_MARSHAL=1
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

# Resolve FDT path.
if [[ "${FDT_ARG}" == /* ]]; then
    FDT_PATH="${FDT_ARG}"
else
    FDT_PATH="${ASTER_HOME}/tools/${FDT_ARG}"
fi

# Step 1: Build RISC-V LoomOS kernel + DTBs.
if (( ! SKIP_KERNEL )); then
    echo "=== [loomOS 1/3] Building LoomOS RISC-V kernel and DTBs ==="
    if (( NO_DOCKER )) || [[ -f "/.dockerenv" ]]; then
        (
            cd "${ASTER_HOME}"
            RUSTFLAGS="${RUSTFLAGS_VAL}" ./build-os.sh
        )
    else
        DOCKER_CMD=(docker)
        if ! docker info >/dev/null 2>&1; then
            DOCKER_CMD=(sudo docker)
        fi

        # Override baked-in proxy ENV vars in asterinas/threadlet:2.0 (which default
        # to socks5h://127.0.0.1:1080) using the host's current proxy settings.
        _host_http_proxy="${http_proxy:-${HTTP_PROXY:-}}"
        _host_https_proxy="${https_proxy:-${HTTPS_PROXY:-${_host_http_proxy}}}"
        _host_all_proxy="${all_proxy:-${ALL_PROXY:-}}"
        _host_no_proxy="${no_proxy:-${NO_PROXY:-localhost,127.0.0.1,::1}}"
        PROXY_ARGS=(
            -e "http_proxy=${_host_http_proxy}"
            -e "HTTP_PROXY=${_host_http_proxy}"
            -e "https_proxy=${_host_https_proxy}"
            -e "HTTPS_PROXY=${_host_https_proxy}"
            -e "all_proxy=${_host_all_proxy}"
            -e "ALL_PROXY=${_host_all_proxy}"
            -e "no_proxy=${_host_no_proxy}"
            -e "NO_PROXY=${_host_no_proxy}"
        )

        HOST_UID="$(id -u)"
        HOST_GID="$(id -g)"

        "${DOCKER_CMD[@]}" run --rm \
            --network=host \
            "${PROXY_ARGS[@]}" \
            -e "RUSTFLAGS=${RUSTFLAGS_VAL}" \
            -v "${ASTER_HOME}:/root/asterinas" \
            -w /root/asterinas \
            "${DOCKER_IMAGE}" \
            bash -lc "set -euo pipefail; for v in http_proxy HTTP_PROXY https_proxy HTTPS_PROXY all_proxy ALL_PROXY; do [[ -z \"\${!v:-}\" ]] && unset \"\$v\"; done; ./build-os.sh; chown -R ${HOST_UID}:${HOST_GID} /root/asterinas/target /root/asterinas/test/build /root/asterinas/osdk/target /root/asterinas/tools/*.dtb 2>/dev/null || true"
    fi
fi

ELF_PATH="${ASTER_HOME}/target/osdk/aster-nix-osdk-bin.qemu_elf"
BIN_PATH="${ASTER_HOME}/target/osdk/aster-nix-osdk-bin.bin"
[[ -f "${ELF_PATH}" ]] || { echo "[error] kernel ELF not found: ${ELF_PATH}" >&2; exit 1; }

# Ensure requested DTB exists (compile from .dts if needed).
if [[ ! -f "${FDT_PATH}" ]]; then
    DTS_PATH="${FDT_PATH%.dtb}.dts"
    if [[ -f "${DTS_PATH}" ]]; then
        dtc -I dts -O dtb -o "${FDT_PATH}" "${DTS_PATH}"
    else
        echo "[error] FDT not found: ${FDT_PATH}" >&2
        exit 1
    fi
fi

# Step 2: Convert kernel ELF -> flat binary (.bin).
echo "=== [loomOS 2/3] Generating flat kernel binary (.bin) ==="
if [[ -f "${CHIPYARD_HOME}/env.sh" ]]; then
    set +u
    source "${CHIPYARD_HOME}/env.sh"
    source "${SCRIPT_DIR}/../script/env.sh"
fi
"${ASTER_HOME}/tools/build_bin.sh"
[[ -f "${BIN_PATH}" ]] || { echo "[error] kernel binary not found: ${BIN_PATH}" >&2; exit 1; }

if (( NO_MARSHAL )); then
    echo "[loomOS] Kernel build complete:"
    ls -lh "${ELF_PATH}" "${BIN_PATH}" "${FDT_PATH}"
    exit 0
fi

# Step 3: Package with OpenSBI and rootfs via FireMarshal.
echo "=== [loomOS 3/3] Packaging FireMarshal workload (${WORKLOAD}) ==="
WORKLOAD_NAME="${WORKLOAD%.json}"
BASE_WORKLOAD_DIR="${FIREMARSHAL_HOME}/boards/firechip/base-workloads"
if [[ ! -d "${BASE_WORKLOAD_DIR}/${WORKLOAD_NAME}" ]]; then
    cp -a "${BASE_WORKLOAD_DIR}/br-base" "${BASE_WORKLOAD_DIR}/${WORKLOAD_NAME}"
fi

WORKLOAD_JSON="${BASE_WORKLOAD_DIR}/${WORKLOAD}"
atropos_render_workload_json "${ASTER_HOME}/tools/tmp.json" "${WORKLOAD_JSON}" "${FDT_PATH}"

cd "${FIREMARSHAL_HOME}"
./marshal build "${WORKLOAD}"
./marshal install "${WORKLOAD}"

OUT_DIR="${FIREMARSHAL_HOME}/images/firechip/${WORKLOAD_NAME}"
echo ""
echo "[loomOS] Asterinas / LoomOS OS image build complete!"
echo "  Kernel ELF      : ${ELF_PATH}"
echo "  Kernel BIN      : ${BIN_PATH}"
echo "  Device Tree     : ${FDT_PATH}"
echo "  OpenSBI Payload : ${OUT_DIR}/${WORKLOAD_NAME}-bin"
echo "  Disk Image      : ${OUT_DIR}/${WORKLOAD_NAME}.img"
echo "  FireSim Workload: ${FIRESIM_HOME}/deploy/workloads/${WORKLOAD}"
