#!/usr/bin/env bash
# Build all Multi-Worker-Thread Nginx experiment binaries (0-RVC RISC-V static):
#   1. bin/spawn_micro            : LoomOS micro-cost breakdown (mmap, page faults, pthread_create, SYS_SEG_CTL)
#   2. bin/nginx_mt_pooled.strip  : Worker thread spawn breakdown & POOL=0/1/2 pre-warming pool
#   3. bin/nginx_mt_iso.strip     : Unified multi-worker per-user-request isolation (AtroposV2, MPK, MMP)
set -euo pipefail

EXP_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
NGX_ROOT="$(cd -- "${EXP_DIR}/.." && pwd)"
BUILD_WORK="${NGX_ROOT}/build_work"
NGX_DIR="${BUILD_WORK}/nginx-1.24.0"
OSSL_DIR="${BUILD_WORK}/openssl-1.1.1w"
OSSL_INC="${BUILD_WORK}/openssl-install/include"
OSSL_LIB="${BUILD_WORK}/openssl-install/lib"
SEG_INC="/home/qxh/Atropos/loomOS/test/benchmark/segment"
CC="${BUILD_WORK}/riscv64-norvc-musl-gcc"

SRC_DIR="${EXP_DIR}/src"
OBJ_DIR="${EXP_DIR}/build"
BIN_DIR="${EXP_DIR}/bin"
mkdir -p "${OBJ_DIR}" "${BIN_DIR}"

NGX_CFLAGS="-pipe -O -W -Wall -Wpointer-arith -Wno-unused-parameter -Werror -g -O2 -march=rv64imafd -mabi=lp64d -mno-relax -fno-stack-protector -I${OSSL_INC} -DNGX_HAVE_EPOLL=1 -DNGX_HAVE_CLEAR_EVENT=1"
NGX_INCS="-I ${NGX_DIR}/src/core -I ${NGX_DIR}/src/event -I ${NGX_DIR}/src/event/modules -I ${NGX_DIR}/src/os/unix -I ${NGX_DIR}/objs -I ${NGX_DIR}/src/http -I ${NGX_DIR}/src/http/modules -I ${SEG_INC}"

check_norvc() {
    local bin="$1"
    local cnt
    cnt=$(riscv64-linux-gnu-objdump -d "${bin}" | awk '/^[[:space:]]+[0-9a-f]+:[[:space:]]+[0-9a-f]{4}[[:space:]]/{c++} END{print c+0}')
    echo "  [check] $(basename "${bin}"): size=$(du -h "${bin}" | cut -f1) RVC_COUNT=${cnt}"
    if [[ "${cnt}" -ne 0 ]]; then
        echo "[ERROR] ${bin} contains ${cnt} compressed RVC instructions!" >&2
        exit 1
    fi
}

echo "=== [1/3] Building spawn_micro ==="
"${CC}" -O2 -march=rv64imafd -mabi=lp64d -mno-relax -fno-stack-protector \
    -I"${SEG_INC}" -static -pthread \
    -o "${BIN_DIR}/spawn_micro" "${SRC_DIR}/spawn_micro.c"
check_norvc "${BIN_DIR}/spawn_micro"

echo "=== [2/3] Building nginx_mt_pooled.strip (POOL=0/1/2 spawn benchmark) ==="
(
    cd "${NGX_DIR}"
    "${CC}" -c ${NGX_CFLAGS} ${NGX_INCS} -o "${OBJ_DIR}/ngx_epoll_module_pool.o" "${SRC_DIR}/ngx_epoll_module_pool.c"
    "${CC}" -c ${NGX_CFLAGS} ${NGX_INCS} -o "${OBJ_DIR}/ngx_mt_seg_pool.o"       "${SRC_DIR}/ngx_mt_seg_pool.c"
    OBJS=$(find objs -name '*.o' ! -name 'ngx_epoll_module.o' ! -name 'ngx_mt_seg.o' | sort)
    "${CC}" -o "${OBJ_DIR}/nginx_mt_pooled" \
        ${OBJS} \
        "${OBJ_DIR}/ngx_epoll_module_pool.o" \
        "${OBJ_DIR}/ngx_mt_seg_pool.o" \
        -static -L"${OSSL_LIB}" -lssl -lcrypto -Wl,-E
)
riscv64-linux-gnu-strip -o "${BIN_DIR}/nginx_mt_pooled.strip" "${OBJ_DIR}/nginx_mt_pooled"
check_norvc "${BIN_DIR}/nginx_mt_pooled.strip"

echo "=== [3/3] Building nginx_mt_iso.strip (AtroposV2 / MPK / MMP per-request isolation) ==="
(
    cd "${OSSL_DIR}"
    "${CC}" -I. -Iinclude -Icrypto/include -Icrypto/modes -Icrypto/evp -Icrypto \
        -O2 -march=rv64imafd -mabi=lp64d -mno-relax -fno-stack-protector -DNDEBUG \
        -c -o "${OBJ_DIR}/e_aes.o" "${SRC_DIR}/e_aes_mt_iso.c"
)
cp "${OSSL_LIB}/libcrypto.a" "${OBJ_DIR}/libcrypto_mt_iso.a"
ar r "${OBJ_DIR}/libcrypto_mt_iso.a" "${OBJ_DIR}/e_aes.o"
ranlib "${OBJ_DIR}/libcrypto_mt_iso.a"
(
    cd "${NGX_DIR}"
    "${CC}" -c ${NGX_CFLAGS} ${NGX_INCS} -o "${OBJ_DIR}/ngx_mt_req_iso.o" "${SRC_DIR}/ngx_mt_req_iso.c"
    OBJS=$(find objs -name '*.o' ! -name 'ngx_mt_seg.o' | sort)
    "${CC}" -o "${OBJ_DIR}/nginx_mt_iso" \
        ${OBJS} \
        "${OBJ_DIR}/ngx_mt_req_iso.o" \
        -static -L"${OSSL_LIB}" -lssl "${OBJ_DIR}/libcrypto_mt_iso.a" -Wl,-E
)
riscv64-linux-gnu-strip -o "${BIN_DIR}/nginx_mt_iso.strip" "${OBJ_DIR}/nginx_mt_iso"
check_norvc "${BIN_DIR}/nginx_mt_iso.strip"

rm -rf "${OBJ_DIR}"
echo "=== All multi-worker experiment binaries built cleanly into ${BIN_DIR} ==="
