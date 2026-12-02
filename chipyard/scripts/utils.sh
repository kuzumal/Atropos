#!/usr/bin/env bash

#######################################
# Common setup. Init MacOS compatibility
# variables.
# Globals:
#   READLINK (best-effort; no GNU requirement)
#######################################
function common_setup
{
    # Prefer system readlink if present; do not require GNU variant
    if command -v readlink >/dev/null 2>&1 ; then
        READLINK=readlink
    else
        READLINK=:
    fi
}

#######################################
# Portable realpath implementation.
# Resolves to an absolute, canonical path without requiring GNU readlink.
# Arguments:
#   $1: path to resolve
#######################################
function realpath_portable
{
    # Prefer python3 if available
    if command -v python3 >/dev/null 2>&1; then
        python3 - "$1" <<'PY'
import os, sys
print(os.path.realpath(sys.argv[1]))
PY
        return
    fi

    # Fallback to perl, commonly available on macOS
    if command -v perl >/dev/null 2>&1; then
        perl -MCwd -e 'print Cwd::abs_path(shift), "\n"' "$1"
        return
    fi

    # Pure shell fallback using readlink (no -f) and cd -P
    target="$1"
    dir="$(dirname -- "$target")"
    base="$(basename -- "$target")"
    [ -d "$target" ] && { dir="$target"; base=""; }

    # Resolve symlinks
    while [ -n "$base" ] && [ -L "$dir/$base" ]; do
        link="$($READLINK "$dir/$base" 2>/dev/null)" || break
        case "$link" in
            /*) target="$link" ;;
             *) target="$dir/$link" ;;
        esac
        dir="$(dirname -- "$target")"
        base="$(basename -- "$target")"
    done

    dir="$(cd -P "$dir" >/dev/null 2>&1 && pwd)"
    [ -n "$base" ] && echo "$dir/$base" || echo "$dir"
}

#######################################
# Error echo wrapper
#######################################
function error
{
    echo "${0##*/}: ${1}" >&2
}

#######################################
# Error then exit wrapper
# Arguments:
#   string to print before exit
#   (optional) int error code
#######################################
function die
{
    error "$1"
    exit "${2:--1}"
}

#######################################
# Save bash options. Must be called
# before a corresponding `restore_bash_options`.
#######################################
function save_bash_options
{
    OLDSTATE=$(set +o)
}

#######################################
# Restore bash options. Must be called
# after a corresponding `save_bash_options`.
#######################################
function restore_bash_options
{
    set +vx; eval "$OLDSTATE"
}

#######################################
# Wrapper around replace-content.py.
# For a file ($1), write out text ($3) into it
# replacing any area designated by $2.
#######################################
function replace_content
{
    # If BASH_SOURCE is undefined, we may be running under zsh, in that case
    # provide a zsh-compatible alternative
    DIR="$(dirname "$(realpath_portable "${BASH_SOURCE[0]:-${(%):-%x}}")")"
    file="$1"
    shift
    key="$1"
    shift
    $DIR/replace-content.py "$file" "$key" "$@"
}

#######################################
# Initialize a Chipyard submodule.
# Uses standard `git submodule update` when $cy_dir is a git repository.
# When $cy_dir is embedded inside another repo (no $cy_dir/.git), preserves
# any already-vendored directory and clones missing submodules from .gitmodules
# at the pinned SHA recorded in scripts/submodule-commits.txt.
# Arguments:
#   $1: Chipyard root directory
#   [--recursive] [--checkout]
#   $N: Submodule path (relative to $cy_dir, or absolute under $cy_dir)
#######################################
function cy_init_submodule
{
    local cy_dir="$1"
    shift

    local recursive=0
    local extra_flags=()
    while [ $# -gt 1 ]; do
        case "$1" in
            --recursive)
                recursive=1
                extra_flags+=(--recursive)
                shift
                ;;
            --checkout|--progress)
                extra_flags+=("$1")
                shift
                ;;
            *)
                break
                ;;
        esac
    done

    local rel_path="$1"
    rel_path="${rel_path#${cy_dir}/}"
    rel_path="${rel_path#./}"
    rel_path="${rel_path%/}"

    if [ -e "${cy_dir}/.git" ]; then
        git -C "${cy_dir}" submodule update --init "${extra_flags[@]}" "${rel_path}"
        return $?
    fi

    local target="${cy_dir}/${rel_path}"
    if [ -d "${target}" ] && [ -n "$(ls -A "${target}" 2>/dev/null)" ]; then
        if [ "${recursive}" -eq 1 ] && [ -e "${target}/.git" ] && [ -f "${target}/.gitmodules" ]; then
            git -C "${target}" submodule update --init --recursive
        else
            echo "[cy_init_submodule] preserving existing directory: ${rel_path}"
        fi
        return 0
    fi

    local gitmodules="${cy_dir}/.gitmodules"
    local commits_file="${cy_dir}/scripts/submodule-commits.txt"
    local sub_name=""
    local url=""
    local sha=""

    sub_name="$(git config -f "${gitmodules}" --get-regexp '^submodule\..*\.path$' 2>/dev/null | awk -v p="${rel_path}" '$2 == p { sub(/^submodule\./, "", $1); sub(/\.path$/, "", $1); print $1; exit }')"
    if [ -n "${sub_name}" ]; then
        url="$(git config -f "${gitmodules}" --get "submodule.${sub_name}.url" 2>/dev/null || true)"
    fi
    if [ -z "${url}" ]; then
        die "cy_init_submodule: could not find URL for '${rel_path}' in ${gitmodules}" 1
    fi

    if [ -f "${commits_file}" ]; then
        sha="$(awk -v p="${rel_path}" '$1 == p { print $2; exit }' "${commits_file}")"
    fi

    echo "[cy_init_submodule] cloning ${rel_path} from ${url}${sha:+ @ ${sha}}"
    mkdir -p "$(dirname "${target}")"
    rm -rf "${target}"
    git clone --no-checkout "${url}" "${target}" || return $?
    if [ -n "${sha}" ]; then
        if ! git -C "${target}" checkout --quiet "${sha}" 2>/dev/null; then
            git -C "${target}" fetch origin "${sha}" && git -C "${target}" checkout --quiet "${sha}" || return $?
        fi
    else
        git -C "${target}" checkout --quiet HEAD || return $?
    fi

    if [ "${recursive}" -eq 1 ] && [ -f "${target}/.gitmodules" ]; then
        git -C "${target}" submodule update --init --recursive || return $?
    fi
}
