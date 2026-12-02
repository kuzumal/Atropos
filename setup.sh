#!/usr/bin/env bash
# Configure repository base paths and host-specific addresses for Threadlet / Atropos.
# Generates env.local.sh at the repository root, which is automatically loaded by
# script/env.sh and all experiment / benchmark / FPGA scripts.

_atropos_setup_main() {
    local detected_repo_root
    detected_repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

    local interactive=0
    local show_only=0
    local reset_only=0
    local opt_repo_dir=""
    local opt_chipyard_home=""
    local opt_firesim_runs_dir=""
    local opt_ssh_key=""
    local opt_fpga_db=""
    local opt_fpga_img=""
    local opt_loomos_base_img=""
    local opt_mountpoint=""
    local opt_linuxsrc=""
    local opt_riscv_objcopy=""
    local opt_host_nic=""
    local opt_tap_iface=""
    local opt_tap_ip=""
    local opt_tap_prefix=""
    local opt_tap_mac=""
    local opt_fpga_ip=""
    local opt_fpga_mac=""
    local opt_guest_ae_dir=""
    local opt_docker_image=""
    local opt_firesim_hwdb=""
    local opt_firesim_build_recipes=""

    while [[ $# -gt 0 ]]; do
        case "$1" in
            -i|--interactive)
                interactive=1
                shift
                ;;
            --show)
                show_only=1
                shift
                ;;
            --reset)
                reset_only=1
                shift
                ;;
            --repo-dir|--base-dir)
                opt_repo_dir="${2:?missing value for $1}"
                shift 2
                ;;
            --chipyard-home)
                opt_chipyard_home="${2:?missing value for $1}"
                shift 2
                ;;
            --firesim-runs-dir)
                opt_firesim_runs_dir="${2:?missing value for $1}"
                shift 2
                ;;
            --ssh-key)
                opt_ssh_key="${2:?missing value for $1}"
                shift 2
                ;;
            --fpga-db)
                opt_fpga_db="${2:?missing value for $1}"
                shift 2
                ;;
            --fpga-img)
                opt_fpga_img="${2:?missing value for $1}"
                shift 2
                ;;
            --loomos-base-img)
                opt_loomos_base_img="${2:?missing value for $1}"
                shift 2
                ;;
            --mountpoint)
                opt_mountpoint="${2:?missing value for $1}"
                shift 2
                ;;
            --linuxsrc)
                opt_linuxsrc="${2:?missing value for $1}"
                shift 2
                ;;
            --riscv-objcopy)
                opt_riscv_objcopy="${2:?missing value for $1}"
                shift 2
                ;;
            --host-nic)
                opt_host_nic="${2:?missing value for $1}"
                shift 2
                ;;
            --tap-iface)
                opt_tap_iface="${2:?missing value for $1}"
                shift 2
                ;;
            --tap-ip)
                opt_tap_ip="${2:?missing value for $1}"
                shift 2
                ;;
            --tap-prefix)
                opt_tap_prefix="${2:?missing value for $1}"
                shift 2
                ;;
            --tap-mac)
                opt_tap_mac="${2:?missing value for $1}"
                shift 2
                ;;
            --fpga-ip)
                opt_fpga_ip="${2:?missing value for $1}"
                shift 2
                ;;
            --fpga-mac)
                opt_fpga_mac="${2:?missing value for $1}"
                shift 2
                ;;
            --guest-ae-dir)
                opt_guest_ae_dir="${2:?missing value for $1}"
                shift 2
                ;;
            --docker-image)
                opt_docker_image="${2:?missing value for $1}"
                shift 2
                ;;
            --firesim-hwdb)
                opt_firesim_hwdb="${2:?missing value for $1}"
                shift 2
                ;;
            --firesim-build-recipes)
                opt_firesim_build_recipes="${2:?missing value for $1}"
                shift 2
                ;;
            -h|--help)
                cat <<'USAGE'
Usage: ./setup.sh [OPTIONS]

Configure repository base paths and host-specific addresses for all Threadlet scripts.
Running ./setup.sh with no options auto-detects paths and writes ./env.local.sh.
You may also run `source ./setup.sh` to load the configured variables into your shell.

Options:
  -i, --interactive                 Prompt interactively for each setting
      --show                        Print the currently resolved configuration and exit
      --reset                       Remove ./env.local.sh and revert to auto-detected defaults
      --repo-dir PATH               Repository base directory (default: directory of setup.sh)
      --chipyard-home PATH          Chipyard directory (default: <repo-dir>/chipyard)
      --firesim-runs-dir PATH       FireSim runtime directory (default: $HOME/FIRESIM_RUNS_DIR)
      --ssh-key PATH                FireSim SSH private key (default: $HOME/.ssh/firesim.pem)
      --fpga-db PATH                FireSim FPGA DB path (default: /opt/firesim-db.json)
      --fpga-img PATH               Linux Buildroot image (default: <firemarshal>/images/firechip/br-base/br-base.img)
      --loomos-base-img PATH        LoomOS FireMarshal base image (default: same as --fpga-img)
      --mountpoint PATH             Mount point for FPGA image staging
      --linuxsrc PATH               Linux kernel source tree for out-of-tree modules
      --riscv-objcopy PATH          Path to riscv64-unknown-elf-objcopy (auto-detected if omitted)
      --firesim-hwdb PATH           FireSim hwdb YAML path
      --firesim-build-recipes PATH  FireSim build recipes YAML path
      --host-nic IFACE              Host NIC for TAP NAT forwarding (default: auto-detected, fallback eno1)
      --tap-iface IFACE             TAP interface name (default: tap0)
      --tap-ip IP                   Host TAP IPv4 address (default: 172.16.0.1)
      --tap-prefix PREFIX           Host TAP subnet prefix length (default: 16)
      --tap-mac MAC                 Host TAP MAC address (default: 8e:6b:35:04:00:00)
      --fpga-ip IP                  Target FPGA IPv4 address (default: 172.16.0.2)
      --fpga-mac MAC                Target FPGA MAC address (default: 00:12:6D:00:00:02)
      --guest-ae-dir PATH           Directory inside FPGA Linux guest (default: /root/Threadlet-AE)
      --docker-image IMAGE          LoomOS build Docker image (default: asterinas/threadlet:2.0)
  -h, --help                        Show this help message
USAGE
                return 0
                ;;
            *)
                echo "[error] unknown option: $1 (use --help for usage)" >&2
                return 2
                ;;
        esac
    done

    local env_file="${ATROPOS_ENV_FILE:-${detected_repo_root}/env.local.sh}"

    if (( reset_only )); then
        if [[ -f "${env_file}" ]]; then
            rm -f "${env_file}"
            echo "[setup] removed ${env_file}"
        else
            echo "[setup] ${env_file} does not exist; already using defaults"
        fi
        return 0
    fi

    if (( show_only )); then
        # shellcheck disable=SC1091
        source "${detected_repo_root}/script/env.sh"
        _atropos_print_config "${env_file}"
        return 0
    fi

    # Resolve defaults, honoring existing env.local.sh for host-specific overrides
    # while always defaulting repo root to the current checkout directory.
    local user_home="${HOME}"
    if [[ -n "${SUDO_USER:-}" ]] && command -v getent >/dev/null 2>&1; then
        user_home="$(getent passwd "${SUDO_USER}" | cut -d: -f6)"
        user_home="${user_home:-${HOME}}"
    fi

    local default_nic=""
    if command -v ip >/dev/null 2>&1; then
        default_nic="$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}')"
    fi
    default_nic="${default_nic:-eno1}"

    local repo_dir="${opt_repo_dir:-${detected_repo_root}}"
    repo_dir="$(cd -- "${repo_dir}" 2>/dev/null && pwd || printf '%s' "${repo_dir}")"

    local chipyard_home="${opt_chipyard_home:-${repo_dir}/chipyard}"
    local firemarshal_home="${chipyard_home}/software/firemarshal"
    local firesim_runs_dir="${opt_firesim_runs_dir:-${FIRESIM_RUNS_DIR:-${user_home}/FIRESIM_RUNS_DIR}}"
    local ssh_key="${opt_ssh_key:-${FIRESIM_SSH_KEY:-${user_home}/.ssh/firesim.pem}}"
    local fpga_db="${opt_fpga_db:-${FIRESIM_FPGA_DB:-/opt/firesim-db.json}}"
    local fpga_img="${opt_fpga_img:-${firemarshal_home}/images/firechip/br-base/br-base.img}"
    local loomos_base_img="${opt_loomos_base_img:-${fpga_img}}"
    local mountpoint="${opt_mountpoint:-${firemarshal_home}/images/firechip/mnt}"
    local linuxsrc="${opt_linuxsrc:-${firemarshal_home}/boards/default/linux}"
    local firesim_hwdb="${opt_firesim_hwdb:-${chipyard_home}/sims/firesim-staging/sample_config_hwdb.yaml}"
    local firesim_build_recipes="${opt_firesim_build_recipes:-${chipyard_home}/sims/firesim-staging/sample_config_build_recipes.yaml}"
    local riscv_objcopy="${opt_riscv_objcopy:-${RISCV_OBJCOPY:-}}"
    if [[ -z "${riscv_objcopy}" ]]; then
        riscv_objcopy="$(command -v riscv64-unknown-elf-objcopy 2>/dev/null || true)"
        if [[ -z "${riscv_objcopy}" && -x "${chipyard_home}/.conda-env/riscv-tools/bin/riscv64-unknown-elf-objcopy" ]]; then
            riscv_objcopy="${chipyard_home}/.conda-env/riscv-tools/bin/riscv64-unknown-elf-objcopy"
        fi
    fi
    local host_nic="${opt_host_nic:-${HOST_NIC:-${default_nic}}}"
    local tap_iface="${opt_tap_iface:-${TAP_IFACE:-tap0}}"
    local tap_ip="${opt_tap_ip:-${TAP_IP:-172.16.0.1}}"
    local tap_prefix="${opt_tap_prefix:-${TAP_PREFIX:-16}}"
    local tap_mac="${opt_tap_mac:-${TAP_MAC:-8e:6b:35:04:00:00}}"
    local fpga_ip="${opt_fpga_ip:-${FPGA_IP:-172.16.0.2}}"
    local fpga_mac="${opt_fpga_mac:-${FPGA_MAC:-00:12:6D:00:00:02}}"
    local guest_ae_dir="${opt_guest_ae_dir:-${GUEST_AE_DIR:-/root/Threadlet-AE}}"
    local docker_image="${opt_docker_image:-${DOCKER_IMAGE:-asterinas/threadlet:2.0}}"

    if (( interactive )); then
        _atropos_prompt() {
            local label="$1"
            local current="$2"
            local reply=""
            read -r -p "${label} [${current}]: " reply
            if [[ -n "${reply}" ]]; then
                printf '%s' "${reply}"
            else
                printf '%s' "${current}"
            fi
        }

        echo "=== Interactive Threadlet / Atropos Environment Setup ==="
        repo_dir="$(_atropos_prompt "Repository base directory (AE_DIR)" "${repo_dir}")"
        chipyard_home="$(_atropos_prompt "Chipyard directory (CHIPYARD_HOME)" "${opt_chipyard_home:-${repo_dir}/chipyard}")"
        firemarshal_home="${chipyard_home}/software/firemarshal"
        firesim_runs_dir="$(_atropos_prompt "FireSim runtime directory (FIRESIM_RUNS_DIR)" "${firesim_runs_dir}")"
        ssh_key="$(_atropos_prompt "FireSim SSH key (FIRESIM_SSH_KEY)" "${ssh_key}")"
        fpga_db="$(_atropos_prompt "FireSim FPGA DB (FIRESIM_FPGA_DB)" "${fpga_db}")"
        fpga_img="$(_atropos_prompt "Linux FPGA image (FPGA_IMG)" "${opt_fpga_img:-${firemarshal_home}/images/firechip/br-base/br-base.img}")"
        loomos_base_img="$(_atropos_prompt "LoomOS base image (LOOMOS_BASE_IMG)" "${opt_loomos_base_img:-${fpga_img}}")"
        linuxsrc="$(_atropos_prompt "Linux kernel source (LINUXSRC)" "${opt_linuxsrc:-${firemarshal_home}/boards/default/linux}")"
        riscv_objcopy="$(_atropos_prompt "RISC-V objcopy (leave blank for auto-detect)" "${riscv_objcopy}")"
        host_nic="$(_atropos_prompt "Host NIC for TAP forwarding (HOST_NIC)" "${host_nic}")"
        tap_iface="$(_atropos_prompt "Host TAP interface (TAP_IFACE)" "${tap_iface}")"
        tap_ip="$(_atropos_prompt "Host TAP IP (TAP_IP)" "${tap_ip}")"
        fpga_ip="$(_atropos_prompt "Target FPGA IP (FPGA_IP)" "${fpga_ip}")"
        fpga_mac="$(_atropos_prompt "Target FPGA MAC (FPGA_MAC)" "${fpga_mac}")"
        guest_ae_dir="$(_atropos_prompt "Guest AE directory (GUEST_AE_DIR)" "${guest_ae_dir}")"
        docker_image="$(_atropos_prompt "LoomOS Docker image (DOCKER_IMAGE)" "${docker_image}")"
        mountpoint="${opt_mountpoint:-${firemarshal_home}/images/firechip/mnt}"
        firesim_hwdb="${opt_firesim_hwdb:-${chipyard_home}/sims/firesim-staging/sample_config_hwdb.yaml}"
        firesim_build_recipes="${opt_firesim_build_recipes:-${chipyard_home}/sims/firesim-staging/sample_config_build_recipes.yaml}"
    fi

    local default_chipyard="${repo_dir}/chipyard"
    local default_firemarshal="${chipyard_home}/software/firemarshal"
    local default_fpga_img="${default_firemarshal}/images/firechip/br-base/br-base.img"
    local default_mountpoint="${default_firemarshal}/images/firechip/mnt"
    local default_linuxsrc="${default_firemarshal}/boards/default/linux"
    local default_hwdb="${chipyard_home}/sims/firesim-staging/sample_config_hwdb.yaml"
    local default_recipes="${chipyard_home}/sims/firesim-staging/sample_config_build_recipes.yaml"

    {
        printf '# Generated by setup.sh on %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
        printf '# Re-run ./setup.sh (or ./setup.sh --interactive) to update.\n\n'
        printf '[[ -n "${AE_DIR:-}" ]] || export AE_DIR=%q\n' "${repo_dir}"

        if [[ "${chipyard_home}" == "${default_chipyard}" ]]; then
            printf '[[ -n "${CHIPYARD_HOME:-}" ]] || export CHIPYARD_HOME="${AE_DIR}/chipyard"\n'
        else
            printf '[[ -n "${CHIPYARD_HOME:-}" ]] || export CHIPYARD_HOME=%q\n' "${chipyard_home}"
        fi

        if [[ "${fpga_img}" != "${default_fpga_img}" ]]; then
            printf '[[ -n "${FPGA_IMG:-}" ]] || export FPGA_IMG=%q\n' "${fpga_img}"
        fi
        if [[ "${loomos_base_img}" != "${fpga_img}" ]]; then
            printf '[[ -n "${LOOMOS_BASE_IMG:-}" ]] || export LOOMOS_BASE_IMG=%q\n' "${loomos_base_img}"
        fi
        if [[ "${mountpoint}" != "${default_mountpoint}" ]]; then
            printf '[[ -n "${MOUNTPOINT:-}" ]] || export MOUNTPOINT=%q\n' "${mountpoint}"
        fi
        if [[ "${linuxsrc}" != "${default_linuxsrc}" ]]; then
            printf '[[ -n "${LINUXSRC:-}" ]] || export LINUXSRC=%q\n' "${linuxsrc}"
        fi
        if [[ "${firesim_hwdb}" != "${default_hwdb}" ]]; then
            printf '[[ -n "${FIRESIM_HWDB:-}" ]] || export FIRESIM_HWDB=%q\n' "${firesim_hwdb}"
        fi
        if [[ "${firesim_build_recipes}" != "${default_recipes}" ]]; then
            printf '[[ -n "${FIRESIM_BUILD_RECIPES:-}" ]] || export FIRESIM_BUILD_RECIPES=%q\n' "${firesim_build_recipes}"
        fi

        printf '[[ -n "${FIRESIM_RUNS_DIR:-}" ]] || export FIRESIM_RUNS_DIR=%q\n' "${firesim_runs_dir}"
        printf '[[ -n "${FIRESIM_SSH_KEY:-}" ]] || export FIRESIM_SSH_KEY=%q\n' "${ssh_key}"
        printf '[[ -n "${FIRESIM_FPGA_DB:-}" ]] || export FIRESIM_FPGA_DB=%q\n' "${fpga_db}"
        if [[ -n "${riscv_objcopy}" ]]; then
            printf '[[ -n "${RISCV_OBJCOPY:-}" ]] || export RISCV_OBJCOPY=%q\n' "${riscv_objcopy}"
        fi
        printf '[[ -n "${HOST_NIC:-}" ]] || export HOST_NIC=%q\n' "${host_nic}"
        printf '[[ -n "${TAP_IFACE:-}" ]] || export TAP_IFACE=%q\n' "${tap_iface}"
        printf '[[ -n "${TAP_IP:-}" ]] || export TAP_IP=%q\n' "${tap_ip}"
        printf '[[ -n "${TAP_PREFIX:-}" ]] || export TAP_PREFIX=%q\n' "${tap_prefix}"
        printf '[[ -n "${TAP_MAC:-}" ]] || export TAP_MAC=%q\n' "${tap_mac}"
        printf '[[ -n "${FPGA_IP:-}" ]] || export FPGA_IP=%q\n' "${fpga_ip}"
        printf '[[ -n "${FPGA_MAC:-}" ]] || export FPGA_MAC=%q\n' "${fpga_mac}"
        printf '[[ -n "${GUEST_AE_DIR:-}" ]] || export GUEST_AE_DIR=%q\n' "${guest_ae_dir}"
        printf '[[ -n "${DOCKER_IMAGE:-}" ]] || export DOCKER_IMAGE=%q\n' "${docker_image}"
    } > "${env_file}"

    # Clear derived variables when re-loading so the freshly written env.local.sh takes effect.
    unset AE_DIR ATROPOS_HOME AE_HOME THREADLET_HOME ASTER_HOME BENCHMARK_HOME \
          CHIPYARD_HOME CY_DIR FIREMARSHAL_HOME FIRESIM_HOME CONFIG_PATH \
          VMLINUX_PATH FPGA_IMG LOOMOS_BASE_IMG MOUNTPOINT MOUNT_POINT FPGA_HOME \
          LINUXSRC FIRESIM_RUNS_DIR FIRESIM_SSH_KEY FIRESIM_FPGA_DB \
          FIRESIM_HWDB FIRESIM_BUILD_RECIPES RISCV_OBJCOPY \
          HOST_NIC TAP_IFACE TAP_IP TAP_PREFIX TAP_MAC FPGA_IP FPGA_MAC \
          GUEST_AE_DIR DOCKER_IMAGE

    # shellcheck disable=SC1091
    source "${detected_repo_root}/script/env.sh"
    echo "[setup] wrote configuration to ${env_file}"
    _atropos_print_config "${env_file}"
}

_atropos_print_config() {
    local env_file="$1"
    cat <<EOF

Configured Threadlet / Atropos Environment:
  Config file          : ${env_file}
  AE_DIR               : ${AE_DIR}
  ASTER_HOME           : ${ASTER_HOME}
  BENCHMARK_HOME       : ${BENCHMARK_HOME}
  CHIPYARD_HOME        : ${CHIPYARD_HOME}
  FIREMARSHAL_HOME     : ${FIREMARSHAL_HOME}
  FIRESIM_HOME         : ${FIRESIM_HOME}
  FIRESIM_RUNS_DIR     : ${FIRESIM_RUNS_DIR}
  FIRESIM_SSH_KEY      : ${FIRESIM_SSH_KEY}
  FIRESIM_FPGA_DB      : ${FIRESIM_FPGA_DB}
  FIRESIM_HWDB         : ${FIRESIM_HWDB}
  FIRESIM_BUILD_RECIPES: ${FIRESIM_BUILD_RECIPES}
  FPGA_IMG             : ${FPGA_IMG}
  LOOMOS_BASE_IMG      : ${LOOMOS_BASE_IMG}
  LINUXSRC             : ${LINUXSRC}
  RISCV_OBJCOPY        : ${RISCV_OBJCOPY:-<auto-detect>}
  HOST_NIC             : ${HOST_NIC}
  TAP_IFACE            : ${TAP_IFACE} (${TAP_IP}/${TAP_PREFIX}, mac ${TAP_MAC})
  FPGA_IP / FPGA_MAC   : ${FPGA_IP} / ${FPGA_MAC}
  GUEST_AE_DIR         : ${GUEST_AE_DIR}
  DOCKER_IMAGE         : ${DOCKER_IMAGE}
EOF

    local warnings=0
    if [[ ! -d "${CHIPYARD_HOME}" ]]; then
        echo "[warn] CHIPYARD_HOME does not exist yet: ${CHIPYARD_HOME}"
        warnings=1
    fi
    if [[ ! -f "${FIRESIM_SSH_KEY}" ]]; then
        echo "[warn] FIRESIM_SSH_KEY not found: ${FIRESIM_SSH_KEY} (override with --ssh-key)"
        warnings=1
    fi
    if [[ ! -d "${FIRESIM_RUNS_DIR}" ]]; then
        echo "[warn] FIRESIM_RUNS_DIR does not exist yet: ${FIRESIM_RUNS_DIR} (override with --firesim-runs-dir)"
        warnings=1
    fi
    if (( warnings )); then
        echo "[note] Warnings above are informational; re-run ./setup.sh --interactive or pass flags to customize."
    fi
}

# Detect whether this script is being sourced or executed directly.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    set -euo pipefail
    _atropos_setup_main "$@"
else
    _atropos_setup_main "$@"
fi
