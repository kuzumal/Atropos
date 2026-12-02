#!/usr/bin/env bash
# Compatibility wrapper for Figure 13 scripts; loads the unified repo environment.
_ENV_FIG13_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "${_ENV_FIG13_DIR}/../env.sh"
