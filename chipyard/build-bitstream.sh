#!/usr/bin/env bash
# Build a Threadlet FireSim Xilinx VCU118 bitstream from ~/Atropos/chipyard
# and register the resulting bitstream_tar in sample_config_hwdb.yaml.
set -eo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../script/env.sh"

RECIPE="${THREADLET_BITSTREAM_RECIPE:-threadlet}"
BUILD_DIR="${FIRESIM_BUILD_DIR:-${HOME}/.firesim_build}"
BUILD_HOST="${FIRESIM_BUILD_HOST:-localhost}"
RECIPES_FILE="${FIRESIM_BUILD_RECIPES}"
HWDB_FILE="${FIRESIM_HWDB}"
REGISTER_HWDB=1

usage() {
    cat <<USAGE
Usage: $0 [OPTIONS]

Build a FireSim FPGA bitstream (default: ${RECIPE}) and register it in hwdb.

Options:
  -r, --recipe NAME       Build recipe name in sample_config_build_recipes.yaml
                          (default: ${RECIPE})
      --recipes PATH      Build recipes YAML (default: ${RECIPES_FILE})
      --hwdb PATH         Hardware DB YAML to register bitstream into (default: ${HWDB_FILE})
      --build-dir PATH    FireSim build directory on build host (default: ${BUILD_DIR})
      --host HOST         Build host name/IP (default: ${BUILD_HOST})
      --no-register       Do not update the hwdb YAML after build completes
  -h, --help              Show this help message
USAGE
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -r|--recipe)
            RECIPE="${2:?missing value for $1}"
            shift 2
            ;;
        --recipes)
            RECIPES_FILE="${2:?missing value for $1}"
            shift 2
            ;;
        --hwdb)
            HWDB_FILE="${2:?missing value for $1}"
            shift 2
            ;;
        --build-dir)
            BUILD_DIR="${2:?missing value for $1}"
            shift 2
            ;;
        --host)
            BUILD_HOST="${2:?missing value for $1}"
            shift 2
            ;;
        --no-register)
            REGISTER_HWDB=0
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

[[ -f "${CHIPYARD_HOME}/env.sh" ]] || { echo "[error] missing ${CHIPYARD_HOME}/env.sh; run chipyard/build-setup.sh first" >&2; exit 1; }
[[ -f "${RECIPES_FILE}" ]] || { echo "[error] missing build recipes file: ${RECIPES_FILE}" >&2; exit 1; }

# Ensure Vivado is on PATH.
if ! command -v vivado >/dev/null 2>&1; then
    for settings in "${VIVADO_SETTINGS:-}" /tools/Xilinx/Vivado/2020.2/settings64.sh /tools/Xilinx/Vivado/*/settings64.sh; do
        if [[ -n "${settings}" && -f "${settings}" ]]; then
            # shellcheck disable=SC1090
            source "${settings}"
            break
        fi
    done
fi
command -v vivado >/dev/null 2>&1 || { echo "[error] vivado not found in PATH; source Vivado settings64.sh or set VIVADO_SETTINGS" >&2; exit 1; }

# Load Chipyard conda environment and re-apply Atropos paths.
set +u
source "${CHIPYARD_HOME}/env.sh"
source "${SCRIPT_DIR}/../script/env.sh"

# Forward HTTP(S) proxy settings to Java/sbt if present.
_http_proxy_url="${http_proxy:-${HTTP_PROXY:-}}"
_https_proxy_url="${https_proxy:-${HTTPS_PROXY:-${_http_proxy_url}}}"
if [[ -n "${_http_proxy_url}" || -n "${_https_proxy_url}" ]]; then
    JAVA_PROXY_OPTS="$(python3 - "${_http_proxy_url}" "${_https_proxy_url}" <<'PY_PROXY'
import sys
from urllib.parse import urlparse
opts = []
for scheme, raw in (("http", sys.argv[1]), ("https", sys.argv[2])):
    if not raw:
        continue
    u = urlparse(raw if "://" in raw else f"http://{raw}")
    if u.hostname:
        opts.append(f"-D{scheme}.proxyHost={u.hostname}")
        if u.port:
            opts.append(f"-D{scheme}.proxyPort={u.port}")
print(" ".join(opts))
PY_PROXY
)"
    if [[ -n "${JAVA_PROXY_OPTS}" ]]; then
        export JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:--Xmx24G -Xss8M -Djava.io.tmpdir=${CHIPYARD_HOME}/.java_tmp} ${JAVA_PROXY_OPTS}"
    fi
fi

# Initialize FireSim deploy config files if missing.
DEPLOY_DIR="${FIRESIM_HOME}/deploy"
if [[ ! -f "${DEPLOY_DIR}/config_hwdb.yaml" ]]; then
    cp "${HWDB_FILE}" "${DEPLOY_DIR}/config_hwdb.yaml"
fi
if [[ ! -f "${DEPLOY_DIR}/config_build_recipes.yaml" ]]; then
    cp "${RECIPES_FILE}" "${DEPLOY_DIR}/config_build_recipes.yaml"
fi

# Generate a clean config_build.yaml for this build.
CONFIG_BUILD_YAML="${DEPLOY_DIR}/config_build.yaml"
cat > "${CONFIG_BUILD_YAML}" <<EOF
build_farm:
  base_recipe: build-farm-recipes/externally_provisioned.yaml
  recipe_arg_overrides:
    default_build_dir: ${BUILD_DIR}
    build_farm_hosts:
        - ${BUILD_HOST}

builds_to_run:
    - ${RECIPE}

agfis_to_share:
    - ${RECIPE}

share_with_accounts:
    somebodysname: 123456789012
EOF

atropos_setup_ssh_agent
mkdir -p "${BUILD_DIR}"

cd "${FIRESIM_HOME}"
source sourceme-manager.sh --skip-ssh-setup
source "${SCRIPT_DIR}/../script/env.sh"

echo "[build-bitstream] Building FireSim bitstream recipe: ${RECIPE}"
echo "[build-bitstream]   Recipes YAML : ${RECIPES_FILE}"
echo "[build-bitstream]   Build config : ${CONFIG_BUILD_YAML}"
echo "[build-bitstream]   Build dir    : ${BUILD_DIR} (host: ${BUILD_HOST})"

firesim buildbitstream -b "${CONFIG_BUILD_YAML}" -r "${RECIPES_FILE}"

BUILT_ENTRY="${DEPLOY_DIR}/built-hwdb-entries/${RECIPE}"
if [[ ! -f "${BUILT_ENTRY}" ]]; then
    echo "[error] expected built hwdb entry not found: ${BUILT_ENTRY}" >&2
    exit 1
fi

if (( REGISTER_HWDB )); then
    python3 - "${HWDB_FILE}" "${BUILT_ENTRY}" "${RECIPE}" <<'PY_HWDB'
import re
import sys
from pathlib import Path

hwdb_path = Path(sys.argv[1])
entry_path = Path(sys.argv[2])
recipe = sys.argv[3]

entry_text = entry_path.read_text(encoding="utf-8").strip()
if "deploy_makefrag_override:" not in entry_text:
    lines = entry_text.splitlines()
    out = []
    inserted = False
    for line in lines:
        out.append(line)
        if line.strip().startswith("deploy_quintuplet_override:"):
            out.append("    deploy_makefrag_override: ../../generators/firechip/chip/src/main/makefrag/firesim")
            inserted = True
    if not inserted:
        out.append("    deploy_makefrag_override: ../../generators/firechip/chip/src/main/makefrag/firesim")
    entry_text = "\n".join(out)

hwdb_text = hwdb_path.read_text(encoding="utf-8")
pattern = re.compile(rf"(?ms)^{re.escape(recipe)}:\n(?:[ \t]+.*\n?)*")
if pattern.search(hwdb_text):
    hwdb_text = pattern.sub(entry_text + "\n", hwdb_text, count=1)
else:
    if hwdb_text and not hwdb_text.endswith("\n"):
        hwdb_text += "\n"
    hwdb_text += "\n" + entry_text + "\n"

hwdb_path.write_text(hwdb_text, encoding="utf-8")
print(f"[build-bitstream] Registered '{recipe}' in {hwdb_path}")
PY_HWDB
    if [[ "${HWDB_FILE}" != "${DEPLOY_DIR}/config_hwdb.yaml" ]]; then
        cp "${HWDB_FILE}" "${DEPLOY_DIR}/config_hwdb.yaml"
    fi
fi

echo "[build-bitstream] Built hwdb entry (${BUILT_ENTRY}):"
cat "${BUILT_ENTRY}"
