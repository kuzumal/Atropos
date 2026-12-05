/*
 * Userspace smoke test for AtroposMPK on LoomOS:
 *   1. Tests rdpkru() / wrpkru() / CSR 0x800 / upkru_cnt (CSR 0xCC0).
 *   2. Tests pkey_alloc() / pkey_mprotect() / pkey_free() syscalls.
 *   3. Verifies WD (read allowed, write traps SIGSEGV) and AD (read & write trap SIGSEGV)
 *      via sigsetjmp/siglongjmp without any syscall on permission switches.
 *   4. Measures average cycles per wrpkru switch.
 */

#include <signal.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

#include "mpk.h"

static sigjmp_buf g_jmp;
static volatile int g_got_sigsegv = 0;

static void segv_handler(int sig) {
    (void)sig;
    g_got_sigsegv = 1;
    /* Re-enable all keys before jumping back so stack/globals remain safe */
    wrpkru(0);
    siglongjmp(g_jmp, 1);
}

static inline uint64_t rdcycle(void) {
    uint64_t c;
    __asm__ volatile("rdcycle %0" : "=r"(c));
    return c;
}

int main(void) {
    printf("=== AtroposMPK Userspace Test ===\n");

    struct sigaction sa;
    sa.sa_handler = segv_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    if (sigaction(SIGSEGV, &sa, NULL) != 0) {
        printf("FAIL: sigaction\n");
        return 1;
    }

    /* 1. Basic wrpkru / rdpkru / CSR checks */
    uint64_t cnt0 = mpk_get_wr_cnt();
    wrpkru(0x12345678u);
    if (rdpkru() != 0x12345678u || rdpkru_csr() != 0x12345678u) {
        printf("FAIL: wrpkru/rdpkru mismatch (got 0x%x / 0x%x)\n", rdpkru(), rdpkru_csr());
        return 2;
    }
    wrpkru(0);
    uint64_t cnt1 = mpk_get_wr_cnt();
    if (cnt1 < cnt0 + 2) {
        printf("FAIL: upkru_cnt did not increment (%llu -> %llu)\n",
               (unsigned long long)cnt0, (unsigned long long)cnt1);
        return 3;
    }
    printf("[PASS] wrpkru/rdpkru/upkru CSR + counter (%llu -> %llu)\n",
           (unsigned long long)cnt0, (unsigned long long)cnt1);

    /* 2. Allocate key + tag a page via pkey_mprotect */
    int pkey = pkey_alloc(0, 0);
    if (pkey <= 0 || pkey >= 16) {
        printf("FAIL: pkey_alloc returned %d\n", pkey);
        return 4;
    }

    volatile uint64_t *buf = (volatile uint64_t *)mmap(
        NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (buf == MAP_FAILED) {
        printf("FAIL: mmap\n");
        return 5;
    }
    buf[0] = 0xCAFEBABE12345678ULL;

    if (pkey_mprotect((void *)buf, 4096, PROT_READ | PROT_WRITE, pkey) != 0) {
        printf("FAIL: pkey_mprotect\n");
        return 6;
    }
    printf("[PASS] pkey_alloc=%d + pkey_mprotect(buf=%p)\n", pkey, (const void *)buf);

    /* 3. WD: read allowed, write traps SIGSEGV */
    wrpkru(MPK_WD(pkey));
    if (buf[0] != 0xCAFEBABE12345678ULL) {
        printf("FAIL: WD blocked read!\n");
        return 7;
    }
    g_got_sigsegv = 0;
    if (sigsetjmp(g_jmp, 1) == 0) {
        buf[0] = 0xBAD0ULL;
        printf("FAIL: WD did NOT trap write!\n");
        return 8;
    }
    if (!g_got_sigsegv) {
        printf("FAIL: WD expected SIGSEGV\n");
        return 9;
    }
    printf("[PASS] WD[%d]: read ok, write trapped SIGSEGV\n", pkey);

    /* 4. AD: read traps SIGSEGV */
    g_got_sigsegv = 0;
    if (sigsetjmp(g_jmp, 1) == 0) {
        wrpkru(MPK_AD(pkey));
        volatile uint64_t v = buf[0];
        (void)v;
        printf("FAIL: AD did NOT trap read!\n");
        return 10;
    }
    if (!g_got_sigsegv) {
        printf("FAIL: AD expected SIGSEGV\n");
        return 11;
    }
    printf("[PASS] AD[%d]: read trapped SIGSEGV\n", pkey);

    /* 5. Re-enable with wrpkru(0) — zero syscalls */
    wrpkru(0);
    buf[0] = 0xDEADBEEF00000001ULL;
    if (buf[0] != 0xDEADBEEF00000001ULL) {
        printf("FAIL: re-enable write failed\n");
        return 12;
    }

    /* 6. Microbenchmark wrpkru latency */
    const int N = 10000;
    uint32_t mask = MPK_AD(pkey);
    uint64_t c0 = rdcycle();
    for (int i = 0; i < N; i++) {
        wrpkru(mask);
        wrpkru(0);
    }
    uint64_t c1 = rdcycle();
    printf("[INFO] wrpkru latency: %llu cycles / %d switches = %.2f cycles/wrpkru\n",
           (unsigned long long)(c1 - c0), 2 * N, (double)(c1 - c0) / (2.0 * N));

    if (pkey_free(pkey) != 0) {
        printf("FAIL: pkey_free(%d)\n", pkey);
        return 13;
    }
    munmap((void *)buf, 4096);
    printf("=== ALL ATROPOS MPK USERSPACE TESTS PASSED ===\n");
    return 0;
}
