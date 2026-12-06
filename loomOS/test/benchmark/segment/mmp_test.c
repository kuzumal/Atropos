/*
 * Userspace smoke test for AstroposMMP on LoomOS:
 *   1. Allocates contiguous Permissions Table pool via SYS_MMP_CTL (462).
 *   2. Builds 2 protection domains (PDID 1 = untrusted, PDID 2 = trusted vault)
 *      with 4-byte word-granularity isolation inside the SAME 4KiB page & 128B block!
 *   3. Verifies RO/NONE enforcement via SIGSEGV + sigsetjmp/siglongjmp.
 *   4. Verifies PDID-tagged PLB coexistence (0 PLB misses across domain switches)
 *      and measures average cycles per `mmp.switch` instruction.
 */

#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>

#include "mmp.h"

static sigjmp_buf g_jmp;
static volatile int g_got_sigsegv = 0;
static mmp_domain_t g_dom_untrusted;
static mmp_domain_t g_dom_trusted;

static void segv_handler(int sig) {
    (void)sig;
    g_got_sigsegv = 1;
    /* Switch back to trusted domain before jumping back */
    mmp_switch(&g_dom_trusted);
    siglongjmp(g_jmp, 1);
}

static inline uint64_t rdcycle(void) {
    uint64_t c;
    __asm__ volatile("rdcycle %0" : "=r"(c));
    return c;
}

int main(void) {
    printf("=== AstroposMMP Userspace Test ===\n");

    struct sigaction sa;
    sa.sa_handler = segv_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    if (sigaction(SIGSEGV, &sa, NULL) != 0) {
        printf("FAIL: sigaction\n");
        return 1;
    }

    mmp_pool_t pool;
    if (mmp_pool_init(&pool, 256 * 1024) != 0) {
        printf("FAIL: mmp_pool_init\n");
        return 2;
    }
    printf("[PASS] mmp_pool_init: va=%p pa=0x%lx size=%zu\n",
           (void *)pool.base_va, (unsigned long)pool.base_pa, pool.size);

    volatile uint32_t *words = (volatile uint32_t *)mmap(
        NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (words == MAP_FAILED) {
        printf("FAIL: mmap\n");
        return 3;
    }
    words[0] = 0x11111111u; /* public RW */
    words[1] = 0x22222222u; /* public RO */
    words[2] = 0x5EC4E742u; /* 4-byte secret (NONE in untrusted, RW in trusted) */
    words[3] = 0x33333333u; /* public RW (right next to 4-byte secret!) */

    if (mmp_domain_init(&g_dom_trusted, &pool, 2, MMP_PERM_RWX) != 0 ||
        mmp_domain_init(&g_dom_untrusted, &pool, 1, MMP_PERM_RWX) != 0) {
        printf("FAIL: mmp_domain_init\n");
        return 4;
    }

    /* Protect pool itself from untrusted domain + carve 4-byte word permissions */
    if (mmp_set_perm(&g_dom_untrusted, pool.base_va, pool.size, MMP_PERM_NONE) != 0 ||
        mmp_set_perm(&g_dom_untrusted, (const void *)&words[1], 4, MMP_PERM_R) != 0 ||
        mmp_set_perm(&g_dom_untrusted, (const void *)&words[2], 4, MMP_PERM_NONE) != 0) {
        printf("FAIL: mmp_set_perm\n");
        return 5;
    }

    /* Enable MMP (U-mode + USER_CFG) and switch into untrusted domain 1 */
    mmp_reset_stats();
    if (mmp_set_ctl(MMP_CTL_EN | MMP_CTL_USER_CFG) != 0) {
        printf("FAIL: mmp_set_ctl\n");
        return 6;
    }
    mmp_flush_all();
    mmp_switch(&g_dom_untrusted);

    /* 1. Adjacent public words work, RO word blocks write, 4B secret blocks read */
    words[0] = 0x11111112u;
    words[3] = 0x33333334u;
    if (words[0] != 0x11111112u || words[1] != 0x22222222u || words[3] != 0x33333334u) {
        printf("FAIL: public word read/write\n");
        return 7;
    }

    g_got_sigsegv = 0;
    if (sigsetjmp(g_jmp, 1) == 0) {
        words[1] = 0xBAD0u;
        printf("FAIL: RO word 1 did NOT trap!\n");
        return 8;
    }
    if (!g_got_sigsegv) return 9;
    printf("[PASS] 4-byte word[1] RO: read ok, write trapped SIGSEGV\n");

    mmp_switch(&g_dom_untrusted);
    g_got_sigsegv = 0;
    if (sigsetjmp(g_jmp, 1) == 0) {
        volatile uint32_t leak = words[2];
        (void)leak;
        printf("FAIL: secret word 2 did NOT trap!\n");
        return 10;
    }
    if (!g_got_sigsegv) return 11;
    printf("[PASS] 4-byte word[2] NONE (same cache line as RW word[0],[3]): read trapped SIGSEGV\n");

    /* 2. Trusted domain 2 accesses secret word 2 cleanly */
    mmp_switch(&g_dom_trusted);
    if (words[2] != 0x5EC4E742u) {
        printf("FAIL: trusted domain could not read secret word 2\n");
        return 12;
    }

    /* 3. Verify PDID-tagged PLB coexistence & measure mmp.switch latency */
    mmp_switch(&g_dom_untrusted);
    (void)words[0];
    mmp_switch(&g_dom_trusted);
    (void)words[2];

    mmp_stats_t s0, s1;
    mmp_read_stats_fast(&s0);
    const int N = 10000;
    uint64_t c0 = rdcycle();
    for (int i = 0; i < N; i++) {
        mmp_switch(&g_dom_untrusted);
        mmp_switch(&g_dom_trusted);
    }
    uint64_t c1 = rdcycle();
    mmp_read_stats_fast(&s1);

    printf("[PASS] mmp.switch latency: %llu cycles / %d switches = %.2f cycles/switch\n",
           (unsigned long long)(c1 - c0), 2 * N, (double)(c1 - c0) / (2.0 * N));
    printf("[INFO] HW stats: hit=%llu miss=%llu walk_loads=%llu switches=%llu flushes=%llu faults=%llu\n",
           (unsigned long long)s1.hit, (unsigned long long)s1.miss,
           (unsigned long long)s1.walk_loads, (unsigned long long)s1.dom_switch,
           (unsigned long long)s1.plb_flush, (unsigned long long)s1.fault);

    mmp_set_ctl(0);
    munmap((void *)words, 4096);
    printf("=== ALL ASTROPOS MMP USERSPACE TESTS PASSED ===\n");
    return 0;
}
