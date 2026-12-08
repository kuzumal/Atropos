/*
 * iso_runtime_bench.c — Pure Runtime Overhead & Miss Cost Characterization
 * for Atropos Segment-Based Isolation vs MPK vs MMP on VCU118 FireSim (1 GHz)
 *
 * ZERO pthread_create! Pure single-threaded CPU0-pinned runtime microbenchmarks:
 *   Part A: Contiguous Hit-Regime & Large-Buffer Runtime Overhead
 *           - stream_16K  (16 KiB = 4 pages, 64 passes = 262,144 word R/W)
 *           - stream_256K (256 KiB = 64 pages, 4 passes = 262,144 word R/W)
 *           - aes_16K     (AES-128-CBC software encrypt on 16 KiB x 4 passes)
 *   Part B: Working-Set Scaling Sweep (N = 1,4,6,7,8,12,16,24,32,48,64 isolated regions)
 *           - B1: 4 KiB page-spaced regions (Seg vs MPK vs MMP-L3), seq round-robin & random
 *           - B2: 256 B sub-page objects w/ 4B guard (Seg vs MMP-L4), seq round-robin & random
 *           Captures exact HW hit/miss/refill/spill/walk_loads counters & cycles/miss!
 *   Part C: Pure Runtime Domain-Switch Latency (1,000 switches, no thread creation)
 *
 * Usage: iso_runtime_bench seg | mpk | mmp
 */

#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "seg_iso.h"
#include "mpk.h"
#include "mmp.h"

extern char __executable_start[];
extern char _end[];

static inline uint64_t rdcycle(void) {
    uint64_t c;
    __asm__ __volatile__("rdcycle %0" : "=r"(c));
    return c;
}

static inline uint64_t xorshift64(uint64_t *s) {
    uint64_t x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    return x;
}

/* ==========================================================================
 * Self-contained AES-128-CBC software kernel (compute + S-box + buffer R/W)
 * ========================================================================== */
static const uint8_t AES_SBOX[256] = {
  0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
  0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
  0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
  0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
  0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
  0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
  0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
  0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
  0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
  0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
  0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
  0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
  0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
  0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
  0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
  0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static inline uint8_t xtime(uint8_t x) {
    return (uint8_t)((x << 1) ^ (((x >> 7) & 1) * 0x1b));
}

static void __attribute__((noinline))
aes128_encrypt_buf(uint8_t *buf, size_t len, const uint8_t rk[176]) {
    uint8_t iv[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
    for (size_t off = 0; off < len; off += 16) {
        uint8_t s[16];
        for (int i = 0; i < 16; i++) s[i] = buf[off + i] ^ iv[i] ^ rk[i];
        for (int r = 1; r <= 10; r++) {
            uint8_t t[16];
            /* SubBytes + ShiftRows */
            t[0]  = AES_SBOX[s[0]];  t[1]  = AES_SBOX[s[5]];  t[2]  = AES_SBOX[s[10]]; t[3]  = AES_SBOX[s[15]];
            t[4]  = AES_SBOX[s[4]];  t[5]  = AES_SBOX[s[9]];  t[6]  = AES_SBOX[s[14]]; t[7]  = AES_SBOX[s[3]];
            t[8]  = AES_SBOX[s[8]];  t[9]  = AES_SBOX[s[13]]; t[10] = AES_SBOX[s[2]];  t[11] = AES_SBOX[s[7]];
            t[12] = AES_SBOX[s[12]]; t[13] = AES_SBOX[s[1]];  t[14] = AES_SBOX[s[6]];  t[15] = AES_SBOX[s[11]];
            if (r < 10) {
                for (int c = 0; c < 4; c++) {
                    int b = c * 4;
                    uint8_t a0 = t[b], a1 = t[b+1], a2 = t[b+2], a3 = t[b+3];
                    uint8_t xr = a0 ^ a1 ^ a2 ^ a3;
                    s[b]   = a0 ^ xr ^ xtime(a0 ^ a1);
                    s[b+1] = a1 ^ xr ^ xtime(a1 ^ a2);
                    s[b+2] = a2 ^ xr ^ xtime(a2 ^ a3);
                    s[b+3] = a3 ^ xr ^ xtime(a3 ^ a0);
                }
            } else {
                for (int i = 0; i < 16; i++) s[i] = t[i];
            }
            const uint8_t *rkp = rk + r * 16;
            for (int i = 0; i < 16; i++) s[i] ^= rkp[i];
        }
        for (int i = 0; i < 16; i++) { buf[off + i] = s[i]; iv[i] = s[i]; }
    }
}

/* ==========================================================================
 * Core timed memory kernels (identical across all 3 bitstreams!)
 * ========================================================================== */
static uint64_t __attribute__((noinline))
kern_stream_rw(volatile uint64_t *buf, size_t nwords, int passes) {
    uint64_t acc = 0;
    for (int p = 0; p < passes; p++) {
        for (size_t i = 0; i < nwords; i++) {
            uint64_t v = buf[i] + 1ULL;
            buf[i] = v;
            acc ^= v;
        }
    }
    return acc;
}

static uint64_t __attribute__((noinline))
kern_regions_seq(uint8_t *base, size_t stride, int N, int total_ops) {
    uint64_t acc = 0;
    int idx = 0;
    for (int i = 0; i < total_ops; i++) {
        volatile uint64_t *p = (volatile uint64_t *)(base + (size_t)idx * stride);
        uint64_t v = *p + 1ULL;
        *p = v;
        acc += v;
        idx++;
        if (idx == N) idx = 0;
    }
    return acc;
}

/* Pre-computed random index array stored in static BSS (covered by locked slot 0) */
#define RAND_OPS 4096
static uint16_t g_rand_idx[RAND_OPS];
static uint8_t  g_aes_rk[176];

static void gen_rand_indices(int N) {
    uint64_t rng = 0x123456789ABCDEF0ULL ^ (uint64_t)N * 0x9E3779B97F4A7C15ULL;
    for (int i = 0; i < RAND_OPS; i++) {
        g_rand_idx[i] = (uint16_t)(xorshift64(&rng) % (uint64_t)N);
    }
}

static uint64_t __attribute__((noinline))
kern_regions_rand(uint8_t *base, size_t stride, int total_ops) {
    uint64_t acc = 0;
    for (int i = 0; i < total_ops; i++) {
        volatile uint64_t *p = (volatile uint64_t *)(base + (size_t)g_rand_idx[i] * stride);
        uint64_t v = *p + 1ULL;
        *p = v;
        acc += v;
    }
    return acc;
}

static void prefault_buf(void *p, size_t len) {
    volatile uint8_t *b = (volatile uint8_t *)p;
    for (size_t off = 0; off < len; off += 4096) b[off] = 1;
}

static const int N_SWEEP[] = { 1, 4, 6, 7, 8, 12, 16, 24, 32, 48, 64 };
static const int N_SWEEP_CNT = (int)(sizeof(N_SWEEP) / sizeof(N_SWEEP[0]));
static volatile uint64_t g_sink = 0;

/* ==========================================================================
 * MODE 1: ATROPOSV2 SEGMENT-BASED ISOLATION
 * ========================================================================== */
static void seg_setup_base_locked(void) {
    uint64_t sp_now = 0;
    __asm__ __volatile__("mv %0, sp" : "=r"(sp_now));
    uint64_t code_base = (uint64_t)(uintptr_t)__executable_start;
    uint64_t code_len  = (uint64_t)((uintptr_t)_end - (uintptr_t)__executable_start);

    seg_sys_set_enable(0);
    seg_sys_clear_all();
    /* Enable TBL_EN before inserting so overflow slots spill cleanly into memory table */
    seg_sys_set_enable(SEG_CTL_TBL_EN);
    /* Lock code+data+BSS in slot 0 and current 8 KiB stack frame in slot 1 -> 6 dynamic HW slots (2..7) */
    seg_sys_set_slot(0, code_base, code_len, SEG_PERM_RWX | SEG_PERM_L);
    seg_sys_set_slot(1, sp_now - 4096ULL, 8192ULL, SEG_PERM_RW | SEG_PERM_L);
}

static void run_seg_bench(uint8_t *arena_4k, uint8_t *arena_sub, uint8_t *buf_256k) {
    printf("=== MODE: ATROPOS_SEGMENT (8 HW slots: 2 locked [code/data, stack] + 6 dynamic + 128-entry spill table) ===\n");
    seg_pin_cpu0();
    seg_sys_reset_stats();

    /* --- Part A: Contiguous Workloads (1 HW segment covers entire buffer -> 0 misses!) --- */
    printf("\n[PART_A_CONTIGUOUS]\n");
    {
        /* A1: stream_16K */
        g_sink ^= kern_stream_rw((volatile uint64_t *)buf_256k, 2048, 4);
        uint64_t b0 = rdcycle();
        g_sink ^= kern_stream_rw((volatile uint64_t *)buf_256k, 2048, 64);
        uint64_t b1 = rdcycle();

        seg_setup_base_locked();
        seg_sys_set_slot(2, (uint64_t)(uintptr_t)buf_256k, 16384ULL, SEG_PERM_RW);
        seg_sys_reset_stats();
        seg_sys_set_enable(SEG_CTL_EN | SEG_CTL_TBL_EN);
        g_sink ^= kern_stream_rw((volatile uint64_t *)buf_256k, 2048, 4);
        struct seg_stats s0, s1;
        seg_user_get_stats(&s0);
        uint64_t t0 = rdcycle();
        g_sink ^= kern_stream_rw((volatile uint64_t *)buf_256k, 2048, 64);
        uint64_t t1 = rdcycle();
        seg_user_get_stats(&s1);
        seg_sys_set_enable(0);
        printf("PART_A name=stream_16K base=%llu iso=%llu hits=%llu misses=%llu refills=%llu spills=%llu faults=%llu\n",
               (unsigned long long)(b1 - b0), (unsigned long long)(t1 - t0),
               (unsigned long long)(s1.hit - s0.hit), (unsigned long long)(s1.miss - s0.miss),
               (unsigned long long)(s1.refill - s0.refill), (unsigned long long)(s1.spill - s0.spill),
               (unsigned long long)(s1.fault - s0.fault));
    }
    {
        /* A2: stream_256K */
        g_sink ^= kern_stream_rw((volatile uint64_t *)buf_256k, 32768, 1);
        uint64_t b0 = rdcycle();
        g_sink ^= kern_stream_rw((volatile uint64_t *)buf_256k, 32768, 4);
        uint64_t b1 = rdcycle();

        seg_setup_base_locked();
        seg_sys_set_slot(2, (uint64_t)(uintptr_t)buf_256k, 262144ULL, SEG_PERM_RW);
        seg_sys_reset_stats();
        seg_sys_set_enable(SEG_CTL_EN | SEG_CTL_TBL_EN);
        g_sink ^= kern_stream_rw((volatile uint64_t *)buf_256k, 32768, 1);
        struct seg_stats s0, s1;
        seg_user_get_stats(&s0);
        uint64_t t0 = rdcycle();
        g_sink ^= kern_stream_rw((volatile uint64_t *)buf_256k, 32768, 4);
        uint64_t t1 = rdcycle();
        seg_user_get_stats(&s1);
        seg_sys_set_enable(0);
        printf("PART_A name=stream_256K base=%llu iso=%llu hits=%llu misses=%llu refills=%llu spills=%llu faults=%llu\n",
               (unsigned long long)(b1 - b0), (unsigned long long)(t1 - t0),
               (unsigned long long)(s1.hit - s0.hit), (unsigned long long)(s1.miss - s0.miss),
               (unsigned long long)(s1.refill - s0.refill), (unsigned long long)(s1.spill - s0.spill),
               (unsigned long long)(s1.fault - s0.fault));
    }
    {
        /* A3: aes_16K (4 passes) */
        aes128_encrypt_buf(buf_256k, 16384, g_aes_rk);
        uint64_t b0 = rdcycle();
        for (int p = 0; p < 4; p++) aes128_encrypt_buf(buf_256k, 16384, g_aes_rk);
        uint64_t b1 = rdcycle();

        seg_setup_base_locked();
        seg_sys_set_slot(2, (uint64_t)(uintptr_t)buf_256k, 16384ULL, SEG_PERM_RW);
        seg_sys_reset_stats();
        seg_sys_set_enable(SEG_CTL_EN | SEG_CTL_TBL_EN);
        aes128_encrypt_buf(buf_256k, 16384, g_aes_rk);
        struct seg_stats s0, s1;
        seg_user_get_stats(&s0);
        uint64_t t0 = rdcycle();
        for (int p = 0; p < 4; p++) aes128_encrypt_buf(buf_256k, 16384, g_aes_rk);
        uint64_t t1 = rdcycle();
        seg_user_get_stats(&s1);
        seg_sys_set_enable(0);
        printf("PART_A name=aes_16K base=%llu iso=%llu hits=%llu misses=%llu refills=%llu spills=%llu faults=%llu\n",
               (unsigned long long)(b1 - b0), (unsigned long long)(t1 - t0),
               (unsigned long long)(s1.hit - s0.hit), (unsigned long long)(s1.miss - s0.miss),
               (unsigned long long)(s1.refill - s0.refill), (unsigned long long)(s1.spill - s0.spill),
               (unsigned long long)(s1.fault - s0.fault));
    }

    /* --- Part B1: 4 KiB Page-Spaced Regions Sweep (N = 1..64) --- */
    printf("\n[PART_B1_4K_REGIONS]\n");
    for (int si = 0; si < N_SWEEP_CNT; si++) {
        int N = N_SWEEP[si];
        gen_rand_indices(N);

        /* Baseline (isolation OFF) */
        g_sink ^= kern_regions_seq(arena_4k, 4096, N, N * 2);
        uint64_t bs0 = rdcycle();
        g_sink ^= kern_regions_seq(arena_4k, 4096, N, RAND_OPS);
        uint64_t bs1 = rdcycle();

        g_sink ^= kern_regions_rand(arena_4k, 4096, 256);
        uint64_t br0 = rdcycle();
        g_sink ^= kern_regions_rand(arena_4k, 4096, RAND_OPS);
        uint64_t br1 = rdcycle();

        /* Isolated (insert N segments of 4096B each; N>6 spills N-6 entries to memory table!) */
        seg_setup_base_locked();
        for (int i = 0; i < N; i++) {
            long rc = seg_sys_insert((uint64_t)(uintptr_t)(arena_4k + (size_t)i * 4096ULL), 4096ULL, SEG_PERM_RW);
            if (rc != 0) { printf("ERROR seg_sys_insert rc=%ld at i=%d N=%d\n", rc, i, N); break; }
        }
        struct seg_stats st_init;
        seg_sys_get_stats(&st_init);
        seg_sys_reset_stats();
        seg_sys_set_enable(SEG_CTL_EN | SEG_CTL_TBL_EN);

        /* Warmup + Seq */
        g_sink ^= kern_regions_seq(arena_4k, 4096, N, N * 2);
        struct seg_stats s0, s1;
        seg_user_get_stats(&s0);
        uint64_t is0 = rdcycle();
        g_sink ^= kern_regions_seq(arena_4k, 4096, N, RAND_OPS);
        uint64_t is1 = rdcycle();
        seg_user_get_stats(&s1);

        /* Warmup + Rand */
        g_sink ^= kern_regions_rand(arena_4k, 4096, 256);
        struct seg_stats r0, r1;
        seg_user_get_stats(&r0);
        uint64_t ir0 = rdcycle();
        g_sink ^= kern_regions_rand(arena_4k, 4096, RAND_OPS);
        uint64_t ir1 = rdcycle();
        seg_user_get_stats(&r1);

        seg_sys_set_enable(0);
        printf("B1_SEQ N=%d tbl_len=%llu base=%llu iso=%llu hits=%llu misses=%llu refills=%llu spills=%llu faults=%llu\n",
               N, (unsigned long long)st_init.tbl_len,
               (unsigned long long)(bs1 - bs0), (unsigned long long)(is1 - is0),
               (unsigned long long)(s1.hit - s0.hit), (unsigned long long)(s1.miss - s0.miss),
               (unsigned long long)(s1.refill - s0.refill), (unsigned long long)(s1.spill - s0.spill),
               (unsigned long long)(s1.fault - s0.fault));
        printf("B1_RND N=%d tbl_len=%llu base=%llu iso=%llu hits=%llu misses=%llu refills=%llu spills=%llu faults=%llu\n",
               N, (unsigned long long)st_init.tbl_len,
               (unsigned long long)(br1 - br0), (unsigned long long)(ir1 - ir0),
               (unsigned long long)(r1.hit - r0.hit), (unsigned long long)(r1.miss - r0.miss),
               (unsigned long long)(r1.refill - r0.refill), (unsigned long long)(r1.spill - r0.spill),
               (unsigned long long)(r1.fault - r0.fault));
    }

    /* --- Part B2: 256 B Sub-Page Objects Sweep (N = 1..64, 252 B RW + 4 B guard) --- */
    printf("\n[PART_B2_SUBPAGE_256B]\n");
    for (int si = 0; si < N_SWEEP_CNT; si++) {
        int N = N_SWEEP[si];
        gen_rand_indices(N);

        g_sink ^= kern_regions_seq(arena_sub, 256, N, N * 2);
        uint64_t bs0 = rdcycle();
        g_sink ^= kern_regions_seq(arena_sub, 256, N, RAND_OPS);
        uint64_t bs1 = rdcycle();

        g_sink ^= kern_regions_rand(arena_sub, 256, 256);
        uint64_t br0 = rdcycle();
        g_sink ^= kern_regions_rand(arena_sub, 256, RAND_OPS);
        uint64_t br1 = rdcycle();

        seg_setup_base_locked();
        for (int i = 0; i < N; i++) {
            seg_sys_insert((uint64_t)(uintptr_t)(arena_sub + (size_t)i * 256ULL), 252ULL, SEG_PERM_RW);
        }
        struct seg_stats st_init;
        seg_sys_get_stats(&st_init);
        seg_sys_reset_stats();
        seg_sys_set_enable(SEG_CTL_EN | SEG_CTL_TBL_EN);

        g_sink ^= kern_regions_seq(arena_sub, 256, N, N * 2);
        struct seg_stats s0, s1;
        seg_user_get_stats(&s0);
        uint64_t is0 = rdcycle();
        g_sink ^= kern_regions_seq(arena_sub, 256, N, RAND_OPS);
        uint64_t is1 = rdcycle();
        seg_user_get_stats(&s1);

        g_sink ^= kern_regions_rand(arena_sub, 256, 256);
        struct seg_stats r0, r1;
        seg_user_get_stats(&r0);
        uint64_t ir0 = rdcycle();
        g_sink ^= kern_regions_rand(arena_sub, 256, RAND_OPS);
        uint64_t ir1 = rdcycle();
        seg_user_get_stats(&r1);

        seg_sys_set_enable(0);
        printf("B2_SEQ N=%d tbl_len=%llu base=%llu iso=%llu hits=%llu misses=%llu refills=%llu spills=%llu faults=%llu\n",
               N, (unsigned long long)st_init.tbl_len,
               (unsigned long long)(bs1 - bs0), (unsigned long long)(is1 - is0),
               (unsigned long long)(s1.hit - s0.hit), (unsigned long long)(s1.miss - s0.miss),
               (unsigned long long)(s1.refill - s0.refill), (unsigned long long)(s1.spill - s0.spill),
               (unsigned long long)(s1.fault - s0.fault));
        printf("B2_RND N=%d tbl_len=%llu base=%llu iso=%llu hits=%llu misses=%llu refills=%llu spills=%llu faults=%llu\n",
               N, (unsigned long long)st_init.tbl_len,
               (unsigned long long)(br1 - br0), (unsigned long long)(ir1 - ir0),
               (unsigned long long)(r1.hit - r0.hit), (unsigned long long)(r1.miss - r0.miss),
               (unsigned long long)(r1.refill - r0.refill), (unsigned long long)(r1.spill - r0.spill),
               (unsigned long long)(r1.fault - r0.fault));
    }

    /* --- Part C: Pure Domain-Switch Microbenchmark (1,000 switches, no pthread_create) --- */
    printf("\n[PART_C_SWITCH]\n");
    {
        uint64_t a_addr = (uint64_t)(uintptr_t)arena_4k;
        uint64_t b_addr = (uint64_t)(uintptr_t)(arena_4k + 4096ULL);
        volatile uint64_t *pa = (volatile uint64_t *)(uintptr_t)a_addr;
        volatile uint64_t *pb = (volatile uint64_t *)(uintptr_t)b_addr;

        /* C1: U-mode direct CSR switch (USER_CFG=1) */
        seg_setup_base_locked();
        seg_sys_set_slot(2, a_addr, 4096ULL, SEG_PERM_RW);
        seg_sys_set_enable(SEG_CTL_EN | SEG_CTL_USER_CFG);
        uint64_t c0 = rdcycle();
        for (int i = 0; i < 500; i++) {
            seg_user_set_slot(2, b_addr, 4096ULL, SEG_PERM_RW);
            *pb += 1ULL;
            seg_user_set_slot(2, a_addr, 4096ULL, SEG_PERM_RW);
            *pa += 1ULL;
        }
        uint64_t c1 = rdcycle();
        seg_sys_set_enable(0);
        printf("PART_C name=seg_umode_1slot_switch switches=1000 total_cyc=%llu\n",
               (unsigned long long)(c1 - c0));

        /* C1b: U-mode direct CSR switch of 4 dynamic slots (e.g., 4-segment domain switch) */
        seg_setup_base_locked();
        for (unsigned k = 0; k < 4; k++)
            seg_sys_set_slot(2 + k, (uint64_t)(uintptr_t)(arena_4k + k * 4096ULL), 4096ULL, SEG_PERM_RW);
        seg_sys_set_enable(SEG_CTL_EN | SEG_CTL_USER_CFG);
        uint64_t c4_0 = rdcycle();
        for (int i = 0; i < 500; i++) {
            for (unsigned k = 0; k < 4; k++)
                seg_user_set_slot(2 + k, (uint64_t)(uintptr_t)(arena_4k + (4 + k) * 4096ULL), 4096ULL, SEG_PERM_RW);
            *(volatile uint64_t *)(arena_4k + 4 * 4096ULL) += 1ULL;
            for (unsigned k = 0; k < 4; k++)
                seg_user_set_slot(2 + k, (uint64_t)(uintptr_t)(arena_4k + k * 4096ULL), 4096ULL, SEG_PERM_RW);
            *(volatile uint64_t *)(arena_4k) += 1ULL;
        }
        uint64_t c4_1 = rdcycle();
        seg_sys_set_enable(0);
        printf("PART_C name=seg_umode_4slot_switch switches=1000 total_cyc=%llu\n",
               (unsigned long long)(c4_1 - c4_0));

        /* C2: S-mode syscall switch (USER_CFG=0, strict OS enforcement) */
        seg_setup_base_locked();
        seg_sys_set_slot(2, a_addr, 4096ULL, SEG_PERM_RW);
        seg_sys_set_enable(SEG_CTL_EN);
        uint64_t s0 = rdcycle();
        for (int i = 0; i < 500; i++) {
            seg_sys_set_slot(2, b_addr, 4096ULL, SEG_PERM_RW);
            *pb += 1ULL;
            seg_sys_set_slot(2, a_addr, 4096ULL, SEG_PERM_RW);
            *pa += 1ULL;
        }
        uint64_t s1 = rdcycle();
        seg_sys_set_enable(0);
        printf("PART_C name=seg_smode_1slot_switch switches=1000 total_cyc=%llu\n",
               (unsigned long long)(s1 - s0));
    }
}

/* ==========================================================================
 * MODE 2: ATROPOS MPK (Intel-style 16-key PTE[62:59] + 32-bit PKRU)
 * ========================================================================== */
static void run_mpk_bench(uint8_t *arena_4k, uint8_t *buf_256k) {
    printf("=== MODE: ATROPOS_MPK (16 PKEYs in PTE[62:59] + 32-bit PKRU, 4 KiB page granularity) ===\n");
    seg_pin_cpu0();
    wrpkru(0);

    int pk1 = pkey_alloc(0, 0);
    int pk2 = pkey_alloc(0, 0);
    if (pk1 <= 0 || pk2 <= 0) {
        printf("ERROR: pkey_alloc failed (%d, %d)\n", pk1, pk2);
        return;
    }

    /* Mask allowing pkey 0 & pk1, blocking all other keys (pk2..15) */
    uint32_t pkru_dom1 = 0xFFFFFFFCu & ~MPK_NONE(pk1);
    uint32_t pkru_dom2 = 0xFFFFFFFCu & ~MPK_NONE(pk2);

    /* --- Part A: Contiguous Workloads --- */
    printf("\n[PART_A_CONTIGUOUS]\n");
    /* Baseline before pkey_mprotect */
    g_sink ^= kern_stream_rw((volatile uint64_t *)buf_256k, 2048, 4);
    uint64_t b16_0 = rdcycle();
    g_sink ^= kern_stream_rw((volatile uint64_t *)buf_256k, 2048, 64);
    uint64_t b16_1 = rdcycle();

    g_sink ^= kern_stream_rw((volatile uint64_t *)buf_256k, 32768, 1);
    uint64_t b256_0 = rdcycle();
    g_sink ^= kern_stream_rw((volatile uint64_t *)buf_256k, 32768, 4);
    uint64_t b256_1 = rdcycle();

    aes128_encrypt_buf(buf_256k, 16384, g_aes_rk);
    uint64_t baes_0 = rdcycle();
    for (int p = 0; p < 4; p++) aes128_encrypt_buf(buf_256k, 16384, g_aes_rk);
    uint64_t baes_1 = rdcycle();

    /* Tag buf_256k with pk1 & enforce pkru_dom1 */
    pkey_mprotect(buf_256k, 262144, PROT_READ | PROT_WRITE, pk1);
    wrpkru(pkru_dom1);

    g_sink ^= kern_stream_rw((volatile uint64_t *)buf_256k, 2048, 4);
    uint64_t i16_0 = rdcycle();
    g_sink ^= kern_stream_rw((volatile uint64_t *)buf_256k, 2048, 64);
    uint64_t i16_1 = rdcycle();

    g_sink ^= kern_stream_rw((volatile uint64_t *)buf_256k, 32768, 1);
    uint64_t i256_0 = rdcycle();
    g_sink ^= kern_stream_rw((volatile uint64_t *)buf_256k, 32768, 4);
    uint64_t i256_1 = rdcycle();

    aes128_encrypt_buf(buf_256k, 16384, g_aes_rk);
    uint64_t iaes_0 = rdcycle();
    for (int p = 0; p < 4; p++) aes128_encrypt_buf(buf_256k, 16384, g_aes_rk);
    uint64_t iaes_1 = rdcycle();

    wrpkru(0);
    printf("PART_A name=stream_16K base=%llu iso=%llu misses=0\n",
           (unsigned long long)(b16_1 - b16_0), (unsigned long long)(i16_1 - i16_0));
    printf("PART_A name=stream_256K base=%llu iso=%llu misses=0\n",
           (unsigned long long)(b256_1 - b256_0), (unsigned long long)(i256_1 - i256_0));
    printf("PART_A name=aes_16K base=%llu iso=%llu misses=0\n",
           (unsigned long long)(baes_1 - baes_0), (unsigned long long)(iaes_1 - iaes_0));

    /* --- Part B1: 4 KiB Page-Spaced Regions Sweep (N = 1..64) --- */
    printf("\n[PART_B1_4K_REGIONS]\n");
    uint64_t base_seq[16], base_rnd[16];
    for (int si = 0; si < N_SWEEP_CNT; si++) {
        int N = N_SWEEP[si];
        gen_rand_indices(N);
        g_sink ^= kern_regions_seq(arena_4k, 4096, N, N * 2);
        uint64_t bs0 = rdcycle();
        g_sink ^= kern_regions_seq(arena_4k, 4096, N, RAND_OPS);
        uint64_t bs1 = rdcycle();
        base_seq[si] = bs1 - bs0;

        g_sink ^= kern_regions_rand(arena_4k, 4096, 256);
        uint64_t br0 = rdcycle();
        g_sink ^= kern_regions_rand(arena_4k, 4096, RAND_OPS);
        uint64_t br1 = rdcycle();
        base_rnd[si] = br1 - br0;
    }

    /* Tag all 64 pages with pk1 and run under active PKRU enforcement */
    pkey_mprotect(arena_4k, 64 * 4096, PROT_READ | PROT_WRITE, pk1);
    wrpkru(pkru_dom1);
    for (int si = 0; si < N_SWEEP_CNT; si++) {
        int N = N_SWEEP[si];
        gen_rand_indices(N);
        g_sink ^= kern_regions_seq(arena_4k, 4096, N, N * 2);
        uint64_t is0 = rdcycle();
        g_sink ^= kern_regions_seq(arena_4k, 4096, N, RAND_OPS);
        uint64_t is1 = rdcycle();

        g_sink ^= kern_regions_rand(arena_4k, 4096, 256);
        uint64_t ir0 = rdcycle();
        g_sink ^= kern_regions_rand(arena_4k, 4096, RAND_OPS);
        uint64_t ir1 = rdcycle();

        printf("B1_SEQ N=%d base=%llu iso=%llu misses=0\n",
               N, (unsigned long long)base_seq[si], (unsigned long long)(is1 - is0));
        printf("B1_RND N=%d base=%llu iso=%llu misses=0\n",
               N, (unsigned long long)base_rnd[si], (unsigned long long)(ir1 - ir0));
    }
    wrpkru(0);

    /* --- Part C: Domain-Switch Latency (wrpkru vs pkey_mprotect) --- */
    printf("\n[PART_C_SWITCH]\n");
    {
        volatile uint64_t *pa = (volatile uint64_t *)arena_4k;
        volatile uint64_t *pb = (volatile uint64_t *)(arena_4k + 4096ULL);
        pkey_mprotect((void *)pa, 4096, PROT_READ | PROT_WRITE, pk1);
        pkey_mprotect((void *)pb, 4096, PROT_READ | PROT_WRITE, pk2);

        wrpkru(pkru_dom1);
        *pa += 1ULL;
        uint64_t c0 = rdcycle();
        for (int i = 0; i < 500; i++) {
            wrpkru(pkru_dom2);
            *pb += 1ULL;
            wrpkru(pkru_dom1);
            *pa += 1ULL;
        }
        uint64_t c1 = rdcycle();
        wrpkru(0);
        printf("PART_C name=mpk_wrpkru_switch switches=1000 total_cyc=%llu\n",
               (unsigned long long)(c1 - c0));

        /* Dynamic pkey_mprotect (1 page & 4 pages, 100 calls each) */
        uint64_t m1_0 = rdcycle();
        for (int i = 0; i < 100; i++) {
            pkey_mprotect((void *)pa, 4096, PROT_READ | PROT_WRITE, (i & 1) ? pk1 : pk2);
        }
        uint64_t m1_1 = rdcycle();
        printf("PART_C name=mpk_pkey_mprotect_1p switches=100 total_cyc=%llu\n",
               (unsigned long long)(m1_1 - m1_0));

        uint64_t m4_0 = rdcycle();
        for (int i = 0; i < 100; i++) {
            pkey_mprotect((void *)pa, 16384, PROT_READ | PROT_WRITE, (i & 1) ? pk1 : pk2);
        }
        uint64_t m4_1 = rdcycle();
        printf("PART_C name=mpk_pkey_mprotect_4p switches=100 total_cyc=%llu\n",
               (unsigned long long)(m4_1 - m4_0));
    }

    pkey_free(pk1);
    pkey_free(pk2);
}

/* ==========================================================================
 * MODE 3: ASTROPOS MMP (32-entry PDID-tagged PLB + 4-level compressed radix PT)
 * ========================================================================== */
static void run_mmp_bench(uint8_t *arena_4k, uint8_t *arena_sub, uint8_t *buf_256k) {
    printf("=== MODE: ASTROPOS_MMP (32-entry PDID-tagged PLB + 4-level compressed radix PT) ===\n");
    mmp_pin_cpu0();
    mmp_set_ctl(0);

    mmp_pool_t pool;
    if (mmp_pool_init(&pool, 512 * 1024) != 0) {
        printf("ERROR: mmp_pool_init failed\n");
        return;
    }

    /* Domain 1: L3 (4 KiB page granularity) on buf_256k & arena_4k */
    mmp_domain_t dom_l3, dom_l4, dom_sw2;
    if (mmp_domain_init(&dom_l3, &pool, 1, MMP_PERM_RWX) != 0 ||
        mmp_domain_init(&dom_l4, &pool, 2, MMP_PERM_RWX) != 0 ||
        mmp_domain_init(&dom_sw2, &pool, 3, MMP_PERM_RWX) != 0) {
        printf("ERROR: mmp_domain_init failed\n");
        return;
    }

    /* Force genuine 4 KiB L3 entries (split L2 super-block!) across buf_256k (64 pages) and arena_4k (64 pages) */
    for (int i = 0; i < 64; i++) {
        mmp_set_perm(&dom_l3, buf_256k + (size_t)i * 4096ULL, 4096, MMP_PERM_RW);
        mmp_set_perm(&dom_l3, arena_4k + (size_t)i * 4096ULL, 4096, MMP_PERM_RW);
    }

    /* Force genuine 4-byte word L4 leaf entries (128B PLB entries!) across:
     *   - arena_sub: 64 x 256B objects (252B RW + 4B NONE guard word)
     *   - buf_256k first 16 KiB (for sub-page stream_16K_L4 test: 128 x 128B PLB entries!) */
    for (int i = 0; i < 64; i++) {
        mmp_set_perm(&dom_l4, arena_sub + (size_t)i * 256ULL, 252, MMP_PERM_RW);
        mmp_set_perm(&dom_l4, arena_sub + (size_t)i * 256ULL + 252ULL, 4, MMP_PERM_NONE);
    }
    for (int i = 0; i < 4; i++) {
        /* Carve 4B NONE word at the last 4 bytes of each 4 KiB page to expand L3 -> L4 leaf */
        mmp_set_perm(&dom_l4, buf_256k + (size_t)i * 4096ULL, 4092, MMP_PERM_RW);
        mmp_set_perm(&dom_l4, buf_256k + (size_t)i * 4096ULL + 4092ULL, 4, MMP_PERM_NONE);
    }

    /* Domain 3 for switch test (PDID 3 allows arena_4k+4K, blocks arena_4k+0) */
    mmp_set_perm(&dom_sw2, arena_4k, 4096, MMP_PERM_NONE);
    mmp_set_perm(&dom_sw2, arena_4k + 4096ULL, 4096, MMP_PERM_RW);

    /* --- Part A: Contiguous Workloads --- */
    printf("\n[PART_A_CONTIGUOUS]\n");
    {
        /* A1: stream_16K (4 pages -> fits in 32-entry PLB under L3!) */
        g_sink ^= kern_stream_rw((volatile uint64_t *)buf_256k, 2048, 4);
        uint64_t b0 = rdcycle();
        g_sink ^= kern_stream_rw((volatile uint64_t *)buf_256k, 2048, 64);
        uint64_t b1 = rdcycle();

        mmp_set_ctl(MMP_CTL_USER_CFG);
        mmp_flush_all();
        mmp_switch(&dom_l3);
        mmp_reset_stats();
        mmp_set_ctl(MMP_CTL_EN | MMP_CTL_USER_CFG);

        g_sink ^= kern_stream_rw((volatile uint64_t *)buf_256k, 2048, 4);
        mmp_stats_t s0, s1;
        mmp_read_stats_fast(&s0);
        uint64_t t0 = rdcycle();
        g_sink ^= kern_stream_rw((volatile uint64_t *)buf_256k, 2048, 64);
        uint64_t t1 = rdcycle();
        mmp_read_stats_fast(&s1);
        mmp_set_ctl(0);
        printf("PART_A name=stream_16K_L3 base=%llu iso=%llu hits=%llu misses=%llu walk_loads=%llu faults=%llu\n",
               (unsigned long long)(b1 - b0), (unsigned long long)(t1 - t0),
               (unsigned long long)(s1.hit - s0.hit), (unsigned long long)(s1.miss - s0.miss),
               (unsigned long long)(s1.walk_loads - s0.walk_loads), (unsigned long long)(s1.fault - s0.fault));

        /* A1b: stream_16K under L4 sub-page (128 x 128B blocks > 32-entry PLB!) */
        mmp_set_ctl(MMP_CTL_USER_CFG);
        mmp_flush_all();
        mmp_switch(&dom_l4);
        mmp_reset_stats();
        mmp_set_ctl(MMP_CTL_EN | MMP_CTL_USER_CFG);

        /* Access 4088 bytes per page (511 u64s/page -> avoid last 4B NONE guard word) */
        uint64_t bl4_0 = 0, bl4_1 = 0;
        mmp_set_ctl(0);
        bl4_0 = rdcycle();
        for (int p = 0; p < 64; p++) {
            for (int pg = 0; pg < 4; pg++) {
                volatile uint64_t *q = (volatile uint64_t *)(buf_256k + pg * 4096ULL);
                for (int w = 0; w < 511; w++) { uint64_t v = q[w] + 1ULL; q[w] = v; g_sink ^= v; }
            }
        }
        bl4_1 = rdcycle();

        mmp_set_ctl(MMP_CTL_USER_CFG);
        mmp_flush_all();
        mmp_switch(&dom_l4);
        mmp_reset_stats();
        mmp_set_ctl(MMP_CTL_EN | MMP_CTL_USER_CFG);
        mmp_read_stats_fast(&s0);
        t0 = rdcycle();
        for (int p = 0; p < 64; p++) {
            for (int pg = 0; pg < 4; pg++) {
                volatile uint64_t *q = (volatile uint64_t *)(buf_256k + pg * 4096ULL);
                for (int w = 0; w < 511; w++) { uint64_t v = q[w] + 1ULL; q[w] = v; g_sink ^= v; }
            }
        }
        t1 = rdcycle();
        mmp_read_stats_fast(&s1);
        mmp_set_ctl(0);
        printf("PART_A name=stream_16K_L4 base=%llu iso=%llu hits=%llu misses=%llu walk_loads=%llu faults=%llu\n",
               (unsigned long long)(bl4_1 - bl4_0), (unsigned long long)(t1 - t0),
               (unsigned long long)(s1.hit - s0.hit), (unsigned long long)(s1.miss - s0.miss),
               (unsigned long long)(s1.walk_loads - s0.walk_loads), (unsigned long long)(s1.fault - s0.fault));
    }
    {
        /* A2: stream_256K under L3 (64 x 4 KiB pages > 32-entry PLB -> PLB thrashing!) */
        g_sink ^= kern_stream_rw((volatile uint64_t *)buf_256k, 32768, 1);
        uint64_t b0 = rdcycle();
        g_sink ^= kern_stream_rw((volatile uint64_t *)buf_256k, 32768, 4);
        uint64_t b1 = rdcycle();

        mmp_set_ctl(MMP_CTL_USER_CFG);
        mmp_flush_all();
        mmp_switch(&dom_l3);
        mmp_reset_stats();
        mmp_set_ctl(MMP_CTL_EN | MMP_CTL_USER_CFG);

        g_sink ^= kern_stream_rw((volatile uint64_t *)buf_256k, 32768, 1);
        mmp_stats_t s0, s1;
        mmp_read_stats_fast(&s0);
        uint64_t t0 = rdcycle();
        g_sink ^= kern_stream_rw((volatile uint64_t *)buf_256k, 32768, 4);
        uint64_t t1 = rdcycle();
        mmp_read_stats_fast(&s1);
        mmp_set_ctl(0);
        printf("PART_A name=stream_256K_L3 base=%llu iso=%llu hits=%llu misses=%llu walk_loads=%llu faults=%llu\n",
               (unsigned long long)(b1 - b0), (unsigned long long)(t1 - t0),
               (unsigned long long)(s1.hit - s0.hit), (unsigned long long)(s1.miss - s0.miss),
               (unsigned long long)(s1.walk_loads - s0.walk_loads), (unsigned long long)(s1.fault - s0.fault));
    }
    {
        /* A3: aes_16K under L3 (fits in PLB) */
        aes128_encrypt_buf(buf_256k, 16384, g_aes_rk);
        uint64_t b0 = rdcycle();
        for (int p = 0; p < 4; p++) aes128_encrypt_buf(buf_256k, 16384, g_aes_rk);
        uint64_t b1 = rdcycle();

        mmp_set_ctl(MMP_CTL_USER_CFG);
        mmp_flush_all();
        mmp_switch(&dom_l3);
        mmp_reset_stats();
        mmp_set_ctl(MMP_CTL_EN | MMP_CTL_USER_CFG);

        aes128_encrypt_buf(buf_256k, 16384, g_aes_rk);
        mmp_stats_t s0, s1;
        mmp_read_stats_fast(&s0);
        uint64_t t0 = rdcycle();
        for (int p = 0; p < 4; p++) aes128_encrypt_buf(buf_256k, 16384, g_aes_rk);
        uint64_t t1 = rdcycle();
        mmp_read_stats_fast(&s1);
        mmp_set_ctl(0);
        printf("PART_A name=aes_16K_L3 base=%llu iso=%llu hits=%llu misses=%llu walk_loads=%llu faults=%llu\n",
               (unsigned long long)(b1 - b0), (unsigned long long)(t1 - t0),
               (unsigned long long)(s1.hit - s0.hit), (unsigned long long)(s1.miss - s0.miss),
               (unsigned long long)(s1.walk_loads - s0.walk_loads), (unsigned long long)(s1.fault - s0.fault));
    }

    /* --- Part B1: 4 KiB Page-Spaced Regions Sweep (MMP-L3, 4 walk loads/miss) --- */
    printf("\n[PART_B1_4K_REGIONS]\n");
    for (int si = 0; si < N_SWEEP_CNT; si++) {
        int N = N_SWEEP[si];
        gen_rand_indices(N);

        g_sink ^= kern_regions_seq(arena_4k, 4096, N, N * 2);
        uint64_t bs0 = rdcycle();
        g_sink ^= kern_regions_seq(arena_4k, 4096, N, RAND_OPS);
        uint64_t bs1 = rdcycle();

        g_sink ^= kern_regions_rand(arena_4k, 4096, 256);
        uint64_t br0 = rdcycle();
        g_sink ^= kern_regions_rand(arena_4k, 4096, RAND_OPS);
        uint64_t br1 = rdcycle();

        mmp_set_ctl(MMP_CTL_USER_CFG);
        mmp_flush_all();
        mmp_switch(&dom_l3);
        mmp_reset_stats();
        mmp_set_ctl(MMP_CTL_EN | MMP_CTL_USER_CFG);

        g_sink ^= kern_regions_seq(arena_4k, 4096, N, N * 2);
        mmp_stats_t s0, s1;
        mmp_read_stats_fast(&s0);
        uint64_t is0 = rdcycle();
        g_sink ^= kern_regions_seq(arena_4k, 4096, N, RAND_OPS);
        uint64_t is1 = rdcycle();
        mmp_read_stats_fast(&s1);

        g_sink ^= kern_regions_rand(arena_4k, 4096, 256);
        mmp_stats_t r0, r1;
        mmp_read_stats_fast(&r0);
        uint64_t ir0 = rdcycle();
        g_sink ^= kern_regions_rand(arena_4k, 4096, RAND_OPS);
        uint64_t ir1 = rdcycle();
        mmp_read_stats_fast(&r1);

        mmp_set_ctl(0);
        printf("B1_SEQ N=%d base=%llu iso=%llu hits=%llu misses=%llu walk_loads=%llu faults=%llu\n",
               N, (unsigned long long)(bs1 - bs0), (unsigned long long)(is1 - is0),
               (unsigned long long)(s1.hit - s0.hit), (unsigned long long)(s1.miss - s0.miss),
               (unsigned long long)(s1.walk_loads - s0.walk_loads), (unsigned long long)(s1.fault - s0.fault));
        printf("B1_RND N=%d base=%llu iso=%llu hits=%llu misses=%llu walk_loads=%llu faults=%llu\n",
               N, (unsigned long long)(br1 - br0), (unsigned long long)(ir1 - ir0),
               (unsigned long long)(r1.hit - r0.hit), (unsigned long long)(r1.miss - r0.miss),
               (unsigned long long)(r1.walk_loads - r0.walk_loads), (unsigned long long)(r1.fault - r0.fault));
    }

    /* --- Part B2: 256 B Sub-Page Objects Sweep (MMP-L4, 5 walk loads/miss) --- */
    printf("\n[PART_B2_SUBPAGE_256B]\n");
    for (int si = 0; si < N_SWEEP_CNT; si++) {
        int N = N_SWEEP[si];
        gen_rand_indices(N);

        g_sink ^= kern_regions_seq(arena_sub, 256, N, N * 2);
        uint64_t bs0 = rdcycle();
        g_sink ^= kern_regions_seq(arena_sub, 256, N, RAND_OPS);
        uint64_t bs1 = rdcycle();

        g_sink ^= kern_regions_rand(arena_sub, 256, 256);
        uint64_t br0 = rdcycle();
        g_sink ^= kern_regions_rand(arena_sub, 256, RAND_OPS);
        uint64_t br1 = rdcycle();

        mmp_set_ctl(MMP_CTL_USER_CFG);
        mmp_flush_all();
        mmp_switch(&dom_l4);
        mmp_reset_stats();
        mmp_set_ctl(MMP_CTL_EN | MMP_CTL_USER_CFG);

        g_sink ^= kern_regions_seq(arena_sub, 256, N, N * 2);
        mmp_stats_t s0, s1;
        mmp_read_stats_fast(&s0);
        uint64_t is0 = rdcycle();
        g_sink ^= kern_regions_seq(arena_sub, 256, N, RAND_OPS);
        uint64_t is1 = rdcycle();
        mmp_read_stats_fast(&s1);

        g_sink ^= kern_regions_rand(arena_sub, 256, 256);
        mmp_stats_t r0, r1;
        mmp_read_stats_fast(&r0);
        uint64_t ir0 = rdcycle();
        g_sink ^= kern_regions_rand(arena_sub, 256, RAND_OPS);
        uint64_t ir1 = rdcycle();
        mmp_read_stats_fast(&r1);

        mmp_set_ctl(0);
        printf("B2_SEQ N=%d base=%llu iso=%llu hits=%llu misses=%llu walk_loads=%llu faults=%llu\n",
               N, (unsigned long long)(bs1 - bs0), (unsigned long long)(is1 - is0),
               (unsigned long long)(s1.hit - s0.hit), (unsigned long long)(s1.miss - s0.miss),
               (unsigned long long)(s1.walk_loads - s0.walk_loads), (unsigned long long)(s1.fault - s0.fault));
        printf("B2_RND N=%d base=%llu iso=%llu hits=%llu misses=%llu walk_loads=%llu faults=%llu\n",
               N, (unsigned long long)(br1 - br0), (unsigned long long)(ir1 - ir0),
               (unsigned long long)(r1.hit - r0.hit), (unsigned long long)(r1.miss - r0.miss),
               (unsigned long long)(r1.walk_loads - r0.walk_loads), (unsigned long long)(r1.fault - r0.fault));
    }

    /* --- Part C: Pure Domain-Switch & 4B Table Update Latency --- */
    printf("\n[PART_C_SWITCH]\n");
    {
        volatile uint64_t *pa = (volatile uint64_t *)arena_4k;
        volatile uint64_t *pb = (volatile uint64_t *)(arena_4k + 4096ULL);

        mmp_set_ctl(MMP_CTL_USER_CFG);
        mmp_flush_all();
        mmp_switch(&dom_l3);
        mmp_set_ctl(MMP_CTL_EN | MMP_CTL_USER_CFG);
        *pa += 1ULL;
        mmp_switch(&dom_sw2);
        *pb += 1ULL;
        mmp_switch(&dom_l3);

        mmp_stats_t s0, s1;
        mmp_read_stats_fast(&s0);
        uint64_t c0 = rdcycle();
        for (int i = 0; i < 500; i++) {
            mmp_switch(&dom_sw2);
            *pb += 1ULL;
            mmp_switch(&dom_l3);
            *pa += 1ULL;
        }
        uint64_t c1 = rdcycle();
        mmp_read_stats_fast(&s1);
        printf("PART_C name=mmp_switch_plb_hit switches=1000 total_cyc=%llu misses=%llu walk_loads=%llu\n",
               (unsigned long long)(c1 - c0),
               (unsigned long long)(s1.miss - s0.miss),
               (unsigned long long)(s1.walk_loads - s0.walk_loads));

        /* Cold switch: flush PLB on every switch (shows cold PLB refill overhead on 2 accesses) */
        mmp_read_stats_fast(&s0);
        uint64_t f0 = rdcycle();
        for (int i = 0; i < 200; i++) {
            mmp_flush_all();
            mmp_switch(&dom_sw2);
            *pb += 1ULL;
            mmp_flush_all();
            mmp_switch(&dom_l3);
            *pa += 1ULL;
        }
        uint64_t f1 = rdcycle();
        mmp_read_stats_fast(&s1);
        mmp_set_ctl(0);
        printf("PART_C name=mmp_switch_plb_cold switches=400 total_cyc=%llu misses=%llu walk_loads=%llu\n",
               (unsigned long long)(f1 - f0),
               (unsigned long long)(s1.miss - s0.miss),
               (unsigned long long)(s1.walk_loads - s0.walk_loads));

        /* 4B word permission update + mmp_flush_va (MMP-Reuse incremental update) */
        mmp_set_ctl(MMP_CTL_USER_CFG);
        mmp_switch(&dom_l4);
        uint64_t u0 = rdcycle();
        for (int i = 0; i < 1000; i++) {
            mmp_set_perm(&dom_l4, arena_sub, 4, (i & 1) ? MMP_PERM_RW : MMP_PERM_R);
            mmp_flush_va(arena_sub);
        }
        uint64_t u1 = rdcycle();
        mmp_set_ctl(0);
        printf("PART_C name=mmp_4b_perm_update switches=1000 total_cyc=%llu\n",
               (unsigned long long)(u1 - u0));
    }
}

int main(int argc, char **argv) {
    if (argc < 2) {
        printf("Usage: %s seg|mpk|mmp\n", argv[0]);
        return 1;
    }

    for (int i = 0; i < 176; i++) g_aes_rk[i] = (uint8_t)(i * 37 + 11);

    /* Allocate a 64 KiB spacer below stack so none of our arenas ever overlap the locked stack slot */
    (void)mmap(NULL, 64 * 1024, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    /* Allocate & pre-fault all benchmark buffers cleanly upfront (0 page faults during timing!) */
    uint8_t *arena_4k  = (uint8_t *)mmap(NULL, 64 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint8_t *arena_sub = (uint8_t *)mmap(NULL, 64 * 256,  PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint8_t *buf_256k  = (uint8_t *)mmap(NULL, 256 * 1024, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (arena_4k == MAP_FAILED || arena_sub == MAP_FAILED || buf_256k == MAP_FAILED) {
        printf("ERROR: mmap failed\n");
        return 2;
    }
    prefault_buf(arena_4k,  64 * 4096);
    prefault_buf(arena_sub, 64 * 256);
    prefault_buf(buf_256k,  256 * 1024);

    if (strcmp(argv[1], "seg") == 0) {
        run_seg_bench(arena_4k, arena_sub, buf_256k);
    } else if (strcmp(argv[1], "mpk") == 0) {
        run_mpk_bench(arena_4k, buf_256k);
    } else if (strcmp(argv[1], "mmp") == 0) {
        run_mmp_bench(arena_4k, arena_sub, buf_256k);
    } else {
        printf("Unknown mode: %s\n", argv[1]);
        return 1;
    }

    printf("=== ISO_RUNTIME_BENCH_DONE (%s) sink=%llu ===\n", argv[1], (unsigned long long)g_sink);
    return 0;
}
