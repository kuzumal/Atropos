#!/usr/bin/env bash
# Build a static, 0-RVC (RV64IMAFD) nginx + OpenSSL binary for Threadlet/LoomOS
# reproducing the ERIM (USENIX Security '19) HTTPS/HTTP nginx benchmark.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../../../.." && pwd)"
SRC_DIR="${SCRIPT_DIR}/build_src"
WORK_DIR="${SCRIPT_DIR}/build_work"
OUT_DIR="${SCRIPT_DIR}/rootfs_overlay"

MUSL_VER="1.2.5"
OPENSSL_VER="1.1.1w"
NGINX_VER="1.24.0"

# Resolve RISC-V 64 crioss-compler (prefer Chipyard's newer GCC 13, fallback to system GCC)
if [[ -x "${REPO_ROOT}/chipyard/.conda-env/riscv-tools/bin/riscv64-unknown-linux-gnu-gcc" ]]; then
    CROSS_PREFIX="${REPO_ROOT}/chipyard/.conda-env/riscv-tools/bin/riscv64-unknown-linux-gnu-"
elif command -v riscv64-linux-gnu-gcc >/dev/null 2>&1; then
    CROSS_PREFIX="riscv64-linux-gnu-"
else
    echo "[error] No riscv64 cross-compiler found" >&2
    exit 1
fi

CC_RAW="${CROSS_PREFIX}gcc"
AR_RAW="${CROSS_PREFIX}ar"
RANLIB_RAW="${CROSS_PREFIX}ranlib"
STRIP_RAW="${CROSS_PREFIX}strip"
OBJDUMP_RAW="${CROSS_PREFIX}objdump"
READELF_RAW="${CROSS_PREFIX}readelf"

NPROC="$(nproc)"
NORVC_FLAGS="-march=rv64imafd -mabi=lp64d -mno-relax -fno-stack-protector"

mkdir -p "${SRC_DIR}" "${WORK_DIR}" "${OUT_DIR}"

echo "=== [ERIM nginx] Using cross-compiler: ${CC_RAW} ==="

# ---------------------------------------------------------------------------
# 1. Build 0-RVC static musl libc
# ---------------------------------------------------------------------------
MUSL_PREFIX="${WORK_DIR}/musl-install"
MUSL_WRAPPER="${WORK_DIR}/riscv64-norvc-musl-gcc"

if [[ ! -f "${MUSL_PREFIX}/lib/libc.a" ]]; then
    echo "=== [1/4] Building 0-RVC musl-${MUSL_VER} ==="
    rm -rf "${WORK_DIR}/musl-${MUSL_VER}"
    tar -xzf "${SRC_DIR}/musl-${MUSL_VER}.tar.gz" -C "${WORK_DIR}"
    pushd "${WORK_DIR}/musl-${MUSL_VER}" >/dev/null
    CC="${CC_RAW}" \
    AR="${AR_RAW}" \
    RANLIB="${RANLIB_RAW}" \
    CROSS_COMPILE="${CROSS_PREFIX}" \
    CFLAGS="-O2 ${NORVC_FLAGS}" \
    LDFLAGS="${NORVC_FLAGS}" \
    bash ./configure \
        --target=riscv64-linux-musl \
        --prefix="${MUSL_PREFIX}" \
        --disable-shared \
        --enable-static \
        --disable-wrapper
    make -j"${NPROC}" AR="${AR_RAW}" RANLIB="${RANLIB_RAW}"
    make install AR="${AR_RAW}" RANLIB="${RANLIB_RAW}"
    popd >/dev/null
else
    echo "=== [1/4] Reusing cached 0-RVC musl-${MUSL_VER} ==="
fi

# Build a 0-RVC runtime helper library (replaces RVC-compiled libgcc.a helpers
# such as __clzdi2, __ctzdi2, and IEEE binary128 soft-float routines used by musl vfprintf).
cat > "${WORK_DIR}/norvc_rt.c" <<'EOF'
#include <stdint.h>

typedef union {
    long double ld;
    struct { uint64_t lo; uint64_t hi; } u;
} tf_t;

typedef union {
    double d;
    uint64_t u;
} df_t;

typedef union {
    float f;
    uint32_t u;
} sf_t;

static long double df_to_tf(double x) {
    df_t in; in.d = x;
    tf_t out;
    uint64_t sign = (in.u >> 63) & 1ULL;
    uint64_t exp  = (in.u >> 52) & 0x7ffULL;
    uint64_t frac = in.u & 0x000fffffffffffffULL;
    if (exp == 0) {
        if (frac == 0) {
            out.u.hi = sign << 63;
            out.u.lo = 0;
            return out.ld;
        }
        int e = -1022;
        while ((frac & (1ULL << 52)) == 0) { frac <<= 1; e--; }
        frac &= 0x000fffffffffffffULL;
        uint64_t e128 = (uint64_t)(e + 16383);
        out.u.hi = (sign << 63) | (e128 << 48) | (frac >> 4);
        out.u.lo = frac << 60;
        return out.ld;
    }
    if (exp == 0x7ffULL) {
        out.u.hi = (sign << 63) | (0x7fffULL << 48) | (frac >> 4);
        out.u.lo = frac << 60;
        return out.ld;
    }
    uint64_t e128 = exp - 1023 + 16383;
    out.u.hi = (sign << 63) | (e128 << 48) | (frac >> 4);
    out.u.lo = frac << 60;
    return out.ld;
}

static double tf_to_df(long double x) {
    tf_t in; in.ld = x;
    df_t out;
    uint64_t sign = (in.u.hi >> 63) & 1ULL;
    int64_t  exp  = (int64_t)((in.u.hi >> 48) & 0x7fffULL);
    uint64_t frac_hi = in.u.hi & 0x0000ffffffffffffULL;
    if (exp == 0) {
        out.u = sign << 63;
        return out.d;
    }
    if (exp == 0x7fff) {
        out.u = (sign << 63) | (0x7ffULL << 52) | (frac_hi << 4) | (in.u.lo >> 60);
        return out.d;
    }
    int64_t e64 = exp - 16383 + 1023;
    if (e64 >= 0x7ff) {
        out.u = (sign << 63) | (0x7ffULL << 52);
        return out.d;
    }
    if (e64 <= 0) {
        out.u = sign << 63;
        return out.d;
    }
    uint64_t frac = (frac_hi << 4) | (in.u.lo >> 60);
    out.u = (sign << 63) | ((uint64_t)e64 << 52) | (frac & 0x000fffffffffffffULL);
    return out.d;
}

long double __extenddftf2(double a) { return df_to_tf(a); }
long double __extendsftf2(float a)  { return df_to_tf((double)a); }
double      __trunctfdf2(long double a) { return tf_to_df(a); }
float       __trunctfsf2(long double a) { return (float)tf_to_df(a); }
long double __addtf3(long double a, long double b) { return df_to_tf(tf_to_df(a) + tf_to_df(b)); }
long double __subtf3(long double a, long double b) { return df_to_tf(tf_to_df(a) - tf_to_df(b)); }
long double __multf3(long double a, long double b) { return df_to_tf(tf_to_df(a) * tf_to_df(b)); }
long double __divtf3(long double a, long double b) { return df_to_tf(tf_to_df(a) / tf_to_df(b)); }
long double __floatsitf(int32_t a)   { return df_to_tf((double)a); }
long double __floatunsitf(uint32_t a){ return df_to_tf((double)a); }
long double __floatditf(int64_t a)   { return df_to_tf((double)a); }
long double __floatunditf(uint64_t a){ return df_to_tf((double)a); }
int32_t     __fixtfsi(long double a) { return (int32_t)tf_to_df(a); }
uint32_t    __fixunstfsi(long double a){ return (uint32_t)tf_to_df(a); }
int64_t     __fixtfdi(long double a) { return (int64_t)tf_to_df(a); }
uint64_t    __fixunstfdi(long double a){ return (uint64_t)tf_to_df(a); }

static int cmp_tf(long double a, long double b, int nan_ret) {
    double da = tf_to_df(a), db = tf_to_df(b);
    if (da != da || db != db) return nan_ret;
    if (da < db) return -1;
    if (da > db) return 1;
    return 0;
}
int __eqtf2(long double a, long double b) { return cmp_tf(a, b, 1); }
int __netf2(long double a, long double b) { return cmp_tf(a, b, 1); }
int __lttf2(long double a, long double b) { return cmp_tf(a, b, 1); }
int __letf2(long double a, long double b) { return cmp_tf(a, b, 1); }
int __gttf2(long double a, long double b) { return cmp_tf(a, b, -1); }
int __getf2(long double a, long double b) { return cmp_tf(a, b, -1); }
int __unordtf2(long double a, long double b) {
    double da = tf_to_df(a), db = tf_to_df(b);
    return (da != da || db != db) ? 1 : 0;
}

int __clzdi2(uint64_t x) {
    if (x == 0) return 64;
    int n = 0;
    if ((x & 0xffffffff00000000ULL) == 0) { n += 32; x <<= 32; }
    if ((x & 0xffff000000000000ULL) == 0) { n += 16; x <<= 16; }
    if ((x & 0xff00000000000000ULL) == 0) { n += 8;  x <<= 8;  }
    if ((x & 0xf000000000000000ULL) == 0) { n += 4;  x <<= 4;  }
    if ((x & 0xc000000000000000ULL) == 0) { n += 2;  x <<= 2;  }
    if ((x & 0x8000000000000000ULL) == 0) { n += 1; }
    return n;
}

int __ctzdi2(uint64_t x) {
    if (x == 0) return 64;
    int n = 0;
    if ((x & 0x00000000ffffffffULL) == 0) { n += 32; x >>= 32; }
    if ((x & 0x000000000000ffffULL) == 0) { n += 16; x >>= 16; }
    if ((x & 0x00000000000000ffULL) == 0) { n += 8;  x >>= 8;  }
    if ((x & 0x000000000000000fULL) == 0) { n += 4;  x >>= 4;  }
    if ((x & 0x0000000000000003ULL) == 0) { n += 2;  x >>= 2;  }
    if ((x & 0x0000000000000001ULL) == 0) { n += 1; }
    return n;
}
EOF
"${CC_RAW}" -O2 ${NORVC_FLAGS} -nostdinc -isystem "${MUSL_PREFIX}/include" -c -o "${WORK_DIR}/norvc_rt.o" "${WORK_DIR}/norvc_rt.c"
"${AR_RAW}" rcs "${MUSL_PREFIX}/lib/libnorvc_rt.a" "${WORK_DIR}/norvc_rt.o"

# Build a 0-RVC static wrapper script around gcc + musl
cat > "${MUSL_WRAPPER}" <<EOF
#!/usr/bin/env bash
exec "${CC_RAW}" \\
    ${NORVC_FLAGS} \\
    -nostdinc \\
    -isystem "${MUSL_PREFIX}/include" \\
    -isystem "\$("${CC_RAW}" -print-file-name=include)" \\
    -specs "${WORK_DIR}/musl.specs" \\
    "\$@"
EOF
chmod +x "${MUSL_WRAPPER}"

cat > "${WORK_DIR}/musl.specs" <<EOF
%rename cpp_options old_cpp_options

*cpp_options:
-nostdinc -isystem ${MUSL_PREFIX}/include -isystem include%s %(old_cpp_options)

*cc1:
%(cc1_cpu) -nostdinc -isystem ${MUSL_PREFIX}/include -isystem include%s

*link_libgcc:
-L${MUSL_PREFIX}/lib -L .%s

*libgcc:
-lnorvc_rt -lgcc

*startfile:
${MUSL_PREFIX}/lib/crt1.o ${MUSL_PREFIX}/lib/crti.o

*endfile:
${MUSL_PREFIX}/lib/crtn.o

*link:
-static -nostdlib -L${MUSL_PREFIX}/lib

EOF

# Sanity-check musl wrapper with a trivial C program
cat > "${WORK_DIR}/test_musl.c" <<'EOF'
#include <stdio.h>
int main(void) { puts("ok"); return 0; }
EOF
"${MUSL_WRAPPER}" -O2 -static -o "${WORK_DIR}/test_musl" "${WORK_DIR}/test_musl.c"
echo "[check] musl hello compiled cleanly: $(ls -lh "${WORK_DIR}/test_musl" | awk '{print $5}')"

# ---------------------------------------------------------------------------
# 2. Build 0-RVC static OpenSSL 1.1.1w (TLS 1.2 + ECDHE-RSA-AES128-GCM-SHA256)
# ---------------------------------------------------------------------------
OPENSSL_PREFIX="${WORK_DIR}/openssl-install"
if [[ ! -f "${OPENSSL_PREFIX}/lib/libssl.a" ]]; then
    echo "=== [2/4] Building 0-RVC OpenSSL-${OPENSSL_VER} ==="
    rm -rf "${WORK_DIR}/openssl-${OPENSSL_VER}"
    tar -xzf "${SRC_DIR}/openssl-${OPENSSL_VER}.tar.gz" -C "${WORK_DIR}"
    pushd "${WORK_DIR}/openssl-${OPENSSL_VER}" >/dev/null
    CC="${MUSL_WRAPPER}" \
    AR="${AR_RAW}" \
    RANLIB="${RANLIB_RAW}" \
    ./Configure linux-generic64 \
        --prefix="${OPENSSL_PREFIX}" \
        --openssldir="/usr/local/ssl" \
        no-asm \
        no-shared \
        no-async \
        no-dso \
        no-engine \
        no-tests \
        no-comp \
        no-ui-console \
        -O2 ${NORVC_FLAGS} -DOPENSSL_NO_SECURE_MEMORY
    make -j"${NPROC}" build_libs
    make install_sw
    popd >/dev/null
else
    echo "=== [2/4] Reusing cached 0-RVC OpenSSL-${OPENSSL_VER} ==="
fi

# ---------------------------------------------------------------------------
# 3. Cross-compile 0-RVC static nginx-1.24.0 with HTTP + SSL (HTTPS)
# ---------------------------------------------------------------------------
echo "=== [3/4] Building 0-RVC static nginx-${NGINX_VER} ==="
rm -rf "${WORK_DIR}/nginx-${NGINX_VER}"
tar -xzf "${SRC_DIR}/nginx-${NGINX_VER}.tar.gz" -C "${WORK_DIR}"
pushd "${WORK_DIR}/nginx-${NGINX_VER}" >/dev/null

# Patch nginx configure scripts for clean cross-compilation to RV64 LP64D Linux:
# 1. Provide known LP64D type sizes in auto/types/sizeof without running target binaries
# 2. Avoid executing target test binaries in auto/feature (treat compile+link success as pass)
# 3. Provide Linux sys_nerr=135 in auto/unix
python3 - <<'PY'
from pathlib import Path

# Patch auto/types/sizeof
p = Path("auto/types/sizeof")
txt = p.read_text()
replacement = '''
case "$ngx_type" in
    int) ngx_size=4 ;;
    long) ngx_size=8 ;;
    "long long") ngx_size=8 ;;
    "void *") ngx_size=8 ;;
    size_t) ngx_size=8 ;;
    off_t) ngx_size=8 ;;
    time_t) ngx_size=8 ;;
    sig_atomic_t) ngx_size=4 ;;
    *) ngx_size=8 ;;
esac
echo " $ngx_size bytes (cross)"
'''
marker = 'ngx_test="$CC $CC_TEST_FLAGS $CC_AUX_FLAGS'
assert marker in txt, "unexpected auto/types/sizeof"
idx = txt.index(marker)
p.write_text(txt[:idx] + replacement + '\n')

# Patch auto/feature: when ngx_feature_run=yes/value/bug, do not execute $NGX_AUTOTEST on host
pf = Path("auto/feature")
ftxt = pf.read_text()
ftxt = ftxt.replace(
'''            if /bin/sh -c $NGX_AUTOTEST >> $NGX_AUTOCONF_ERR 2>&1; then
                echo " found"
                ngx_found=yes''',
'''            if true; then
                echo " found (cross)"
                ngx_found=yes'''
)
ftxt = ftxt.replace(
'''            if /bin/sh -c $NGX_AUTOTEST >> $NGX_AUTOCONF_ERR 2>&1; then
                echo " found"
                ngx_found=yes
                if test -n "$ngx_feature_name"; then
                    have=$ngx_have_feature . auto/have
                fi''',
'''            if true; then
                echo " found (cross)"
                ngx_found=yes
                if test -n "$ngx_feature_name"; then
                    have=$ngx_have_feature . auto/have
                fi'''
)
ftxt = ftxt.replace(
'''            if /bin/sh -c $NGX_AUTOTEST >> $NGX_AUTOCONF_ERR 2>&1; then
                echo " not found"

            else
                echo " found"''',
'''            if true; then
                echo " not found (cross)"

            else
                echo " found"'''
)
ftxt = ftxt.replace(
'''            if /bin/sh -c $NGX_AUTOTEST >> $NGX_AUTOCONF_ERR 2>&1; then
                echo " found"
                ngx_found=yes
                cat << END >> $NGX_AUTO_CONFIG_H

#ifndef $ngx_feature_name
#define $ngx_feature_name  `$NGX_AUTOTEST`
#endif

END''',
'''            if true; then
                echo " found (cross value)"
                ngx_found=yes
                cat << END >> $NGX_AUTO_CONFIG_H

#ifndef $ngx_feature_name
#define $ngx_feature_name  135
#endif

END'''
)
pf.write_text(ftxt)

# Patch auto/endianness: RISC-V 64 is little-endian
pe = Path("auto/endianness")
pe.write_text('''
echo "checking for system byte ordering ... little endian (cross)"
have=NGX_HAVE_LITTLE_ENDIAN . auto/have
''')

# Patch auto/os/linux: force Linux cross target without uname mismatch
pl = Path("auto/os/linux")
ltxt = pl.read_text()
ltxt = ltxt.replace('version=`uname -r', 'version="5.13.0" #')
pl.write_text(ltxt)
PY

bash ./configure \
    --crossbuild=Linux::riscv64 \
    --prefix=/usr/local/nginx \
    --with-cc="${MUSL_WRAPPER}" \
    --with-cc-opt="-O2 ${NORVC_FLAGS} -I${OPENSSL_PREFIX}/include -DNGX_HAVE_EPOLL=1 -DNGX_HAVE_CLEAR_EVENT=1" \
    --with-ld-opt="-static -L${OPENSSL_PREFIX}/lib" \
    --with-http_ssl_module \
    --without-http_rewrite_module \
    --without-http_gzip_module \
    --without-pcre \
    --without-http_upstream_zone_module \
    --without-http_limit_conn_module \
    --without-http_limit_req_module \
    --without-http_geo_module \
    --without-http_map_module \
    --without-http_split_clients_module \
    --without-http_referer_module \
    --without-http_proxy_module \
    --without-http_fastcgi_module \
    --without-http_uwsgi_module \
    --without-http_scgi_module \
    --without-http_grpc_module \
    --without-http_memcached_module \
    --without-http_empty_gif_module \
    --without-http_browser_module \
    --without-http_upstream_hash_module \
    --without-http_upstream_ip_hash_module \
    --without-http_upstream_least_conn_module \
    --without-http_upstream_random_module \
    --without-http_upstream_keepalive_module \
    --without-http_upstream_zone_module \
    --without-mail_pop3_module \
    --without-mail_imap_module \
    --without-mail_smtp_module

# Ensure ngx_auto_config.h has proper cross-compiled values for LoomOS/RISC-V64
cat >> objs/ngx_auto_config.h <<'EOF'
#undef NGX_SYS_NERR
#define NGX_SYS_NERR  135
#undef NGX_PTR_SIZE
#define NGX_PTR_SIZE  8
#undef NGX_MAX_SIZE_T_VALUE
#define NGX_MAX_SIZE_T_VALUE  9223372036854775807LL
#undef NGX_SIZE_T_LEN
#define NGX_SIZE_T_LEN  (sizeof("-9223372036854775808") - 1)
#undef NGX_MAX_OFF_T_VALUE
#define NGX_MAX_OFF_T_VALUE  9223372036854775807LL
#undef NGX_OFF_T_LEN
#define NGX_OFF_T_LEN  (sizeof("-9223372036854775808") - 1)
#undef NGX_TIME_T_SIZE
#define NGX_TIME_T_SIZE  8
#undef NGX_TIME_T_LEN
#define NGX_TIME_T_LEN  (sizeof("-9223372036854775808") - 1)
#undef NGX_MAX_TIME_T_VALUE
#define NGX_MAX_TIME_T_VALUE  9223372036854775807LL
#undef NGX_HAVE_SO_SNDLOWAT
#undef NGX_HAVE_ACCEPT4
#define NGX_HAVE_ACCEPT4 1
#undef NGX_HAVE_EPOLL
#define NGX_HAVE_EPOLL 1
#undef NGX_HAVE_CLEAR_EVENT
#define NGX_HAVE_CLEAR_EVENT 1
#undef NGX_HAVE_SENDFILE
#undef NGX_HAVE_SENDFILE64
#undef NGX_HAVE_CPU_AFFINITY
#undef NGX_HAVE_SCHED_SETAFFINITY
#undef NGX_HAVE_MAP_ANON
#define NGX_HAVE_MAP_ANON 1
#undef NGX_HAVE_SYSVSHM
#undef NGX_HAVE_POSIX_SEM
#undef NGX_HAVE_FILE_AIO
#undef NGX_HAVE_EVENTFD
#undef NGX_HAVE_EVENTFD_SYS
#undef NGX_HAVE_PR_SET_DUMPABLE
#undef NGX_HAVE_PR_SET_KEEPCAPS
#undef NGX_HAVE_CAPABILITIES
#undef NGX_HAVE_CRYPT_R
#undef NGX_HAVE_O_DIRECT
#undef NGX_HAVE_ALIGNED_DIRECTIO
#undef NGX_HAVE_STATFS
#undef NGX_HAVE_STATVFS
#undef NGX_HAVE_DLOPEN
#undef NGX_HAVE_GNU_CRYPT_R
EOF

# Fix OpenSSL link order in objs/Makefile (-lssl -lcrypto)
sed -i 's|-lssl -lcrypto|-L'"${OPENSSL_PREFIX}"'/lib -lssl -lcrypto|g' objs/Makefile

make -j"${NPROC}"
popd >/dev/null

# ---------------------------------------------------------------------------
# 4. Verify 0 RVC instructions & assemble ERIM overlay
# ---------------------------------------------------------------------------
echo "=== [4/4] Verifying 0-RVC static binary & preparing ERIM overlay ==="
NGINX_BIN="${WORK_DIR}/nginx-${NGINX_VER}/objs/nginx"
mkdir -p "${OUT_DIR}/usr/local/nginx/sbin" \
         "${OUT_DIR}/usr/local/nginx/conf" \
         "${OUT_DIR}/usr/local/nginx/logs" \
         "${OUT_DIR}/usr/local/nginx/html" \
         "${OUT_DIR}/usr/local/nginx/client_body_temp" \
         "${OUT_DIR}/usr/local/nginx/proxy_temp" \
         "${OUT_DIR}/usr/local/nginx/fastcgi_temp" \
         "${OUT_DIR}/usr/local/nginx/uwsgi_temp" \
         "${OUT_DIR}/usr/local/nginx/scgi_temp"

cp "${NGINX_BIN}" "${OUT_DIR}/usr/local/nginx/sbin/nginx"
"${STRIP_RAW}" "${OUT_DIR}/usr/local/nginx/sbin/nginx"

# Verify ELF header & ZERO 16-bit compressed (RVC) instructions!
"${READELF_RAW}" -h "${OUT_DIR}/usr/local/nginx/sbin/nginx" | grep -E "Class:|Machine:|Flags:"
python3 - "${OBJDUMP_RAW}" "${OUT_DIR}/usr/local/nginx/sbin/nginx" <<'PY'
import re, subprocess, sys
objdump, binary = sys.argv[1], sys.argv[2]
out = subprocess.check_output([objdump, "-d", binary], text=True)
rvc = []
cur_fn = "<unknown>"
for line in out.splitlines():
    if line.endswith(">:"):
        cur_fn = line
        continue
    m = re.match(r"^\s*[0-9a-f]+:\s+([0-9a-f]+)\s+", line)
    if m and len(m.group(1)) == 4:
        rvc.append((cur_fn, line.strip()))
if rvc:
    print(f"[ERROR] Found {len(rvc)} RVC (16-bit compressed) instructions in {binary}!", file=sys.stderr)
    seen = set()
    for fn, l in rvc:
        if fn not in seen:
            seen.add(fn)
            print(f"  {fn} -> {l}", file=sys.stderr)
        if len(seen) >= 20:
            break
    sys.exit(1)
print(f"[OK] Verified 0 RVC instructions in {binary}")
PY

# Generate self-signed RSA-2048 cert & key for ERIM HTTPS (ECDHE-RSA-AES128-GCM-SHA256)
if [[ ! -f "${OUT_DIR}/usr/local/nginx/conf/server.crt" ]]; then
    openssl req -x509 -newkey rsa:2048 -nodes \
        -keyout "${OUT_DIR}/usr/local/nginx/conf/server.key" \
        -out "${OUT_DIR}/usr/local/nginx/conf/server.crt" \
        -days 3650 \
        -subj "/CN=172.16.0.2/O=ERIM-LoomOS-Bench" 2>/dev/null
fi

# Minimal mime.types
cat > "${OUT_DIR}/usr/local/nginx/conf/mime.types" <<'EOF'
types {
    text/html                html htm;
    text/plain               txt;
    application/octet-stream bin;
}
EOF

# ERIM-style nginx.conf:
# - Single worker (matching ERIM's single-core nginx server setup)
# - HTTPS (TLS 1.2 + ECDHE-RSA-AES128-GCM-SHA256, matching ERIM USENIX Security '19)
# - HTTP on port 8080 for baseline comparison
cat > "${OUT_DIR}/usr/local/nginx/conf/nginx.conf" <<'EOF'
user root;
daemon off;
master_process off;
worker_processes 1;
pid /tmp/nginx.pid;
error_log /tmp/nginx_error.log warn;

events {
    worker_connections 256;
    use epoll;
}

http {
    include mime.types;
    default_type application/octet-stream;
    access_log off;
    sendfile off;
    tcp_nopush off;
    tcp_nodelay on;
    keepalive_timeout 65;
    keepalive_requests 100000;

    server {
        listen 172.16.0.2:8080;
        server_name _;
        root /usr/local/nginx/html;

        location / {
            index index.html;
        }
    }

    server {
        listen 172.16.0.2:8443 ssl;
        server_name _;
        root /usr/local/nginx/html;

        ssl_certificate     /usr/local/nginx/conf/server.crt;
        ssl_certificate_key /usr/local/nginx/conf/server.key;
        ssl_protocols       TLSv1.2;
        ssl_ciphers         ECDHE-RSA-AES128-GCM-SHA256;
        ssl_prefer_server_ciphers on;
        ssl_session_cache   builtin:1000;
        ssl_session_timeout 5m;

        location / {
            index index.html;
        }
    }
}
EOF

# Generate ERIM static payload files: 0KB, 1KB, 2KB, 4KB, 8KB, 16KB, 32KB, 64KB, 128KB
# Using deterministic ASCII content so initramfs.cpio.gz compresses them to <1 KB!
python3 - "${OUT_DIR}/usr/local/nginx/html" <<'PY'
import sys
from pathlib import Path
html = Path(sys.argv[1])
(html / "index.html").write_text("<html><body><h1>ERIM Nginx on Threadlet/LoomOS</h1></body></html>\n")
(html / "0kb.bin").write_bytes(b"")
for kb in (1, 2, 4, 8, 16, 32, 64, 128):
    (html / f"{kb}kb.bin").write_bytes(b"A" * (kb * 1024))
PY

# Guest helper launcher script
cat > "${OUT_DIR}/usr/local/nginx/start_erim_nginx.sh" <<'EOF'
#!/bin/sh
echo "[erim-nginx] Starting nginx (HTTP :8080, HTTPS TLSv1.2 ECDHE-RSA-AES128-GCM-SHA256 :8443)..."
exec /usr/local/nginx/sbin/nginx -p /usr/local/nginx -c /usr/local/nginx/conf/nginx.conf
EOF
chmod +x "${OUT_DIR}/usr/local/nginx/start_erim_nginx.sh"

ls -lh "${OUT_DIR}/usr/local/nginx/sbin/nginx"
echo "[OK] ERIM nginx RISC-V overlay ready at ${OUT_DIR}"
