#!/usr/bin/env bash

set -e

# this should be run from chipyard repo top
RDIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

rm -rf $RDIR/toolchains/libgloss/build.log
rm -rf $RDIR/toolchains/riscv-tools/riscv-isa-sim/build.log
rm -rf $RDIR/toolchains/riscv-tools/riscv-pk/build.log
rm -rf $RDIR/toolchains/riscv-tools/riscv-tests/build.log
if [ -d "$RDIR/generators/constellation" ] && [ -e "$RDIR/generators/constellation/.git" ]; then
    (
        pushd "$RDIR/generators/constellation"
        if [ -d espresso ]; then
            git submodule deinit -f espresso || true
        fi
        popd
    )
fi
if [ -d "$RDIR/tools/cde" ] && [ -e "$RDIR/tools/cde/.git" ]; then
    (
        pushd "$RDIR/tools/cde"
        git config --local status.showUntrackedFiles no
        popd
    )
fi
if [ -d "$RDIR/generators/cva6/src/main/resources/cva6/vsrc" ] && [ -e "$RDIR/generators/cva6/.git" ]; then
    (
        pushd "$RDIR/generators/cva6/src/main/resources/cva6/vsrc"
        if [ -d cva6 ]; then
            git submodule deinit -f cva6 || true
        fi
        popd
    )
fi
