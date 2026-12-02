#!/usr/bin/env bash

# Sets up FireSim for use as a library within Chipyard

set -e
set -o pipefail

CYDIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
source "$CYDIR/scripts/utils.sh"

cd "$CYDIR"

# Reenable the FireSim submodule
if [ -e "$CYDIR/.git" ]; then
    git config --unset submodule.sims/firesim.update || true
fi
cy_init_submodule "$CYDIR" sims/firesim
pushd sims/firesim
./build-setup.sh "$@" --library
popd
