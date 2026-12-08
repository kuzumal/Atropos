/*
 * linux_pthread_clone_prof.c — End-to-End Userspace + Linux 6.6 Kernel Breakdown
 * of pthread_create / SYS_clone on FireSim VCU118 (4-core Sv48 Rocket, 0-RVC)
 *
 * Uses the exact same static musl libc + 0-RVC compilation as LoomOS pthread_clone_prof,
 * enabling a strict apples-to-apples breakdown across:
 *   Mode 1: 4-core SMP (unpinned)
 *   Mode 2: CPU0-pinned (sched_setaffinity CPU0 — mirrors LoomOS BSP pinning)
 *
 * Each mode measures:
 *   0. Baseline syscalls (SYS_getpid, SYS_rt_sigprocmask)
 *   A. Sequential musl pthread_create (pre-faulted 256KiB stack, 5 runs) -> tests VMAP_STACK cache hit/miss
 *   B. Sequential musl pthread_create (default stack: mmap + guard mprotect, 3 runs)
 *   C. Raw SYS_clone (220) bypassing musl completely (pre-faulted stack, 4 runs)
 *   D. Burst concurrent musl pthread_create (6 live threads held on barrier before join)
 *      -> guarantees draining per-CPU NR_CACHED_STACKS=2 and hitting cold __vmalloc_node_range + 4-core TLB IPI
 */

#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

static inline uint64_t rdcycle(void) {
    uint64_t c;
    __asm__ __volatile__("rdcycle %0" : "=r"(c));
    return c;
}

static void dump_kernel_prof(void) {
    register uint64_t a0 __asm__("a0") = 0xDEADc10eULL;
    register uint64_t a1 __asm__("a1") = 0;
    register uint64_t a2 __asm__("a2") = 0;
    register uint64_t a3 __asm__("a3") = 0;
    register uint64_t a4 __asm__("a4") = 0;
    register uint64_t a7 __asm__("a7") = 220; /* SYS_clone on riscv64 */
    __asm__ __volatile__("ecall"
                         : "+r"(a0)
                         : "r"(a1), "r"(a2), "r"(a3), "r"(a4), "r"(a7)
                         : "memory");
}

static volatile int g_done = 0;
static volatile int g_burst_release = 0;
static volatile int g_burst_ready = 0;

static void *noop_thread(void *arg) {
    (void)arg;
    __atomic_store_n(&g_done, 1, __ATOMIC_RELEASE);
    return NULL;
}

static void *barrier_thread(void *arg) {
    (void)arg;
    __atomic_add_fetch(&g_burst_ready, 1, __ATOMIC_ACQ_REL);
    while (!__atomic_load_n(&g_burst_release, __ATOMIC_ACQUIRE)) {
        sched_yield();
    }
    return NULL;
}

static long raw_clone_noop(void *stack_top, volatile int *done_ptr) {
    uint64_t flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM;
    register uint64_t a0 __asm__("a0") = flags;
    register uint64_t a1 __asm__("a1") = (uint64_t)(uintptr_t)stack_top;
    register uint64_t a2 __asm__("a2") = 0;
    register uint64_t a3 __asm__("a3") = 0;
    register uint64_t a4 __asm__("a4") = 0;
    register uint64_t a7 __asm__("a7") = 220;
    register uint64_t s2_done __asm__("s2") = (uint64_t)(uintptr_t)done_ptr;

    __asm__ __volatile__(
        "ecall\n"
        "bnez a0, 1f\n"
        "fence rw, w\n"
        "li t0, 1\n"
        "sw t0, 0(s2)\n"
        "li a0, 0\n"
        "li a7, 93\n"
        "ecall\n"
        "1:\n"
        : "+r"(a0)
        : "r"(a1), "r"(a2), "r"(a3), "r"(a4), "r"(a7), "r"(s2_done)
        : "t0", "memory");
    return (long)a0;
}

static void prefault(void *p, size_t len) {
    volatile uint8_t *b = (volatile uint8_t *)p;
    for (size_t off = 0; off < len; off += 4096) b[off] = 0;
}

static char g_out[16384];
static size_t g_out_len = 0;

#define LOGF(...) do { \
    int _n = snprintf(g_out + g_out_len, sizeof(g_out) - g_out_len, __VA_ARGS__); \
    if (_n > 0 && g_out_len + (size_t)_n < sizeof(g_out)) g_out_len += (size_t)_n; \
} while (0)

static void run_suite(const char *label, void *stacks[6], size_t st_sz) {
    LOGF("\n====================================================================\n");
    LOGF("MODE: %s (parent cpu=%d)\n", label, sched_getcpu());
    LOGF("====================================================================\n");

    /* 0. Baseline syscalls */
    {
        uint64_t t0 = rdcycle();
        for (int i = 0; i < 10; i++) (void)syscall(SYS_getpid);
        uint64_t t1 = rdcycle();
        sigset_t oldset;
        uint64_t t2 = rdcycle();
        for (int i = 0; i < 10; i++) {
            (void)syscall(SYS_rt_sigprocmask, SIG_SETMASK, NULL, &oldset, 8);
        }
        uint64_t t3 = rdcycle();
        LOGF("=== BASELINE SYSCALLS (avg over 10) ===\n");
        LOGF("SYS_getpid:          %llu cyc\n", (unsigned long long)((t1 - t0) / 10));
        LOGF("SYS_rt_sigprocmask:  %llu cyc\n", (unsigned long long)((t3 - t2) / 10));
    }

    /* A. Sequential musl pthread_create (pre-faulted 256KiB stack, 5 runs) */
    LOGF("\n=== TEST A: musl pthread_create sequential (pre-faulted 256KiB stack) ===\n");
    for (int i = 0; i < 5; i++) {
        pthread_t tid;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setstack(&attr, stacks[i], st_sz);
        __atomic_store_n(&g_done, 0, __ATOMIC_RELAXED);
        uint64_t t0 = rdcycle();
        int rc = pthread_create(&tid, &attr, noop_thread, NULL);
        uint64_t t1 = rdcycle();
        pthread_attr_destroy(&attr);
        while (!__atomic_load_n(&g_done, __ATOMIC_ACQUIRE)) sched_yield();
        uint64_t t2 = rdcycle();
        if (rc == 0) pthread_join(tid, NULL);
        usleep(2000);
        LOGF("  run%d: pthread_create=%llu cyc | create+run_to_done=%llu cyc\n",
             i, (unsigned long long)(t1 - t0), (unsigned long long)(t2 - t0));
    }

    /* B. Sequential musl pthread_create (default stack: mmap + guard mprotect, 3 runs) */
    LOGF("\n=== TEST B: musl pthread_create default stack (mmap + guard mprotect) ===\n");
    for (int i = 0; i < 3; i++) {
        pthread_t tid;
        __atomic_store_n(&g_done, 0, __ATOMIC_RELAXED);
        uint64_t t0 = rdcycle();
        int rc = pthread_create(&tid, NULL, noop_thread, NULL);
        uint64_t t1 = rdcycle();
        while (!__atomic_load_n(&g_done, __ATOMIC_ACQUIRE)) sched_yield();
        uint64_t t2 = rdcycle();
        if (rc == 0) pthread_join(tid, NULL);
        usleep(2000);
        LOGF("  run%d: pthread_create=%llu cyc | create+run_to_done=%llu cyc\n",
             i, (unsigned long long)(t1 - t0), (unsigned long long)(t2 - t0));
    }

    /* C. Raw SYS_clone (220) bypassing musl completely (4 runs) */
    LOGF("\n=== TEST C: Raw SYS_clone (220) (bypassing musl, pre-faulted stack) ===\n");
    for (int i = 0; i < 4; i++) {
        __atomic_store_n(&g_done, 0, __ATOMIC_RELAXED);
        void *sp_top = (void *)(((uintptr_t)stacks[i] + st_sz - 64) & ~15ULL);
        uint64_t t0 = rdcycle();
        long ctid = raw_clone_noop(sp_top, &g_done);
        uint64_t t1 = rdcycle();
        while (!__atomic_load_n(&g_done, __ATOMIC_ACQUIRE)) sched_yield();
        uint64_t t2 = rdcycle();
        usleep(2000);
        LOGF("  run%d: raw_sys_clone=%llu cyc (tid=%ld) | clone+run_to_done=%llu cyc\n",
             i, (unsigned long long)(t1 - t0), ctid, (unsigned long long)(t2 - t0));
    }

    /* D. Burst concurrent musl pthread_create (6 threads held alive before join) */
    LOGF("\n=== TEST D: Burst concurrent musl pthread_create (6 live threads -> VMAP_STACK miss) ===\n");
    {
        pthread_t tids[6];
        uint64_t dt[6];
        __atomic_store_n(&g_burst_release, 0, __ATOMIC_RELAXED);
        __atomic_store_n(&g_burst_ready, 0, __ATOMIC_RELAXED);
        for (int i = 0; i < 6; i++) {
            pthread_attr_t attr;
            pthread_attr_init(&attr);
            pthread_attr_setstack(&attr, stacks[i], st_sz);
            uint64_t t0 = rdcycle();
            int rc = pthread_create(&tids[i], &attr, barrier_thread, NULL);
            uint64_t t1 = rdcycle();
            pthread_attr_destroy(&attr);
            dt[i] = (rc == 0) ? (t1 - t0) : 0;
        }
        __atomic_store_n(&g_burst_release, 1, __ATOMIC_RELEASE);
        for (int i = 0; i < 6; i++) {
            pthread_join(tids[i], NULL);
            LOGF("  burst%d: pthread_create=%llu cyc\n", i, (unsigned long long)dt[i]);
        }
    }
}

int main(void) {
    /* Let boot UART FIFO drain completely so CPU0 sees zero UART TX IRQs during timing */
    usleep(50000);

    /* First sentinel enables U-mode rdcycle on all CPUs and clears ring buffer */
    dump_kernel_prof();

    size_t st_sz = 256 * 1024;
    void *stacks[6];
    for (int i = 0; i < 6; i++) {
        stacks[i] = mmap(NULL, st_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        prefault(stacks[i], st_sz);
    }

    /* Mode 1: 4-core SMP (default affinity across CPUs 0..3) -> kernel records #00..#17 */
    run_suite("SMP_4CORE", stacks, st_sz);

    /* Mode 2: Pinned to CPU 0 (mirrors LoomOS BSP pinning) -> kernel records #18..#35 */
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(0, &set);
    if (sched_setaffinity(0, sizeof(set), &set) != 0) {
        perror("sched_setaffinity");
    }
    usleep(5000);
    run_suite("PINNED_CPU0", stacks, st_sz);

    /* Now print ALL userspace results cleanly, wait for UART drain, then dump kernel ring */
    fwrite(g_out, 1, g_out_len, stdout);
    printf("\n=== KERNEL [linux_clone_prof] BREAKDOWN DUMP (#00..#17=SMP_4CORE, #18..#35=PINNED_CPU0) ===\n");
    fflush(stdout);
    usleep(50000);
    dump_kernel_prof();
    usleep(50000);
    printf("\n=== LINUX_CLONE_PROF_ALL_DONE ===\n");
    fflush(stdout);
    return 0;
}
