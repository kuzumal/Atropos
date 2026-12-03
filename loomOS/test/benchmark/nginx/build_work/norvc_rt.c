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
