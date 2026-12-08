#!/usr/bin/env bash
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
OBJ_DIR="${EXP_DIR}/build_iso_uni"
BIN_DIR="${EXP_DIR}/bin"
rm -rf "${OBJ_DIR}"
mkdir -p "${OBJ_DIR}" "${BIN_DIR}"

NGX_CFLAGS="-pipe -O -W -Wall -Wpointer-arith -Wno-unused-parameter -Werror -g -O2 -march=rv64imafd -mabi=lp64d -mno-relax -fno-stack-protector -I${OSSL_INC} -DNGX_HAVE_EPOLL=1 -DNGX_HAVE_CLEAR_EVENT=1"
NGX_INCS="-I ${SRC_DIR} -I ${NGX_DIR}/src/core -I ${NGX_DIR}/src/event -I ${NGX_DIR}/src/event/modules -I ${NGX_DIR}/src/os/unix -I ${NGX_DIR}/objs -I ${NGX_DIR}/src/http -I ${NGX_DIR}/src/http/modules -I ${SEG_INC}"

echo "=== Building OpenSSL e_aes_mt_iso.o ==="
(
    cd "${OSSL_DIR}"
    "${CC}" -I. -Iinclude -Icrypto/include -Icrypto/modes -Icrypto/evp -Icrypto \
        -O2 -march=rv64imafd -mabi=lp64d -mno-relax -fno-stack-protector -DNDEBUG \
        -c -o "${OBJ_DIR}/e_aes.o" "${SRC_DIR}/e_aes_mt_iso.c"
)
cp "${OSSL_LIB}/libcrypto.a" "${OBJ_DIR}/libcrypto_uni.a"
ar r "${OBJ_DIR}/libcrypto_uni.a" "${OBJ_DIR}/e_aes.o"
ranlib "${OBJ_DIR}/libcrypto_uni.a"

echo "=== Building nginx_http_iso_unified ==="
(
    cd "${NGX_DIR}"
    "${CC}" -c ${NGX_CFLAGS} ${NGX_INCS} -o "${OBJ_DIR}/ngx_http_iso_unified.o"  "${SRC_DIR}/ngx_http_iso_unified.c"
    "${CC}" -c ${NGX_CFLAGS} ${NGX_INCS} -o "${OBJ_DIR}/ngx_http_request_prof.o"  "${SRC_DIR}/ngx_http_request_prof.c"
    "${CC}" -c ${NGX_CFLAGS} ${NGX_INCS} -o "${OBJ_DIR}/ngx_epoll_module_prof.o"  "${SRC_DIR}/ngx_epoll_module_prof.c"
    "${CC}" -c ${NGX_CFLAGS} ${NGX_INCS} -o "${OBJ_DIR}/ngx_event_openssl_prof.o" "${SRC_DIR}/ngx_event_openssl_prof.c"
    "${CC}" -c ${NGX_CFLAGS} ${NGX_INCS} -o "${OBJ_DIR}/ngx_palloc_prof.o"        "${SRC_DIR}/ngx_palloc_prof.c"

    OBJS=$(find objs -name '*.o' \
        ! -name 'ngx_mt_seg.o' \
        ! -name 'ngx_http_request.o' \
        ! -name 'ngx_epoll_module.o' \
        ! -name 'ngx_event_openssl.o' \
        ! -name 'ngx_palloc.o' | sort)

    "${CC}" -o "${OBJ_DIR}/nginx_http_iso_unified" \
        ${OBJS} \
        "${OBJ_DIR}/ngx_http_iso_unified.o" \
        "${OBJ_DIR}/ngx_http_request_prof.o" \
        "${OBJ_DIR}/ngx_epoll_module_prof.o" \
        "${OBJ_DIR}/ngx_event_openssl_prof.o" \
        "${OBJ_DIR}/ngx_palloc_prof.o" \
        -static -L"${OSSL_LIB}" -lssl "${OBJ_DIR}/libcrypto_uni.a" -Wl,-E
)

riscv64-linux-gnu-strip -o "${BIN_DIR}/nginx_http_iso_unified.strip" "${OBJ_DIR}/nginx_http_iso_unified"
cnt=$(riscv64-linux-gnu-objdump -d "${BIN_DIR}/nginx_http_iso_unified.strip" | awk '/^[[:space:]]+[0-9a-f]+:[[:space:]]+[0-9a-f]{4}[[:space:]]/{c++} END{print c+0}')
echo "  [check] nginx_http_iso_unified.strip: size=$(du -h "${BIN_DIR}/nginx_http_iso_unified.strip" | cut -f1) RVC_COUNT=${cnt}"
if [[ "${cnt}" -ne 0 ]]; then
    echo "[ERROR] RVC_COUNT=${cnt} != 0!" >&2
    exit 1
fi
rm -rf "${OBJ_DIR}"
echo "=== Built ${BIN_DIR}/nginx_http_iso_unified.strip cleanly ==="
