/*
 * pthread_clone_prof.c — End-to-End Userspace + LoomOS Kernel Breakdown of pthread_create / SYS_clone
 *
 * Measures:
 *   1. Baseline syscall cost (SYS_getpid, SYS_rt_sigprocmask)
 *   2. musl pthread_create with pre-faulted 256 KiB stack (Run 0 cold first thread + Runs 1..4 steady-state)
 *   3. musl pthread_create with default stack (incl. musl mmap + mprotect guard page)
 *   4. Raw SYS_clone (220) bypassing musl completely (pre-faulted stack)
 *   5. Triggers LoomOS kernel [clone_prof] ring buffer dump (0xDEAD_C10E sentinel)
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

static void *noop_thread(void *arg) {
    (void)arg;
    g_done = 1;
    return NULL;
}

/* Raw SYS_clone (220) on riscv64:
 *   clone(flags, stack, parent_tid, tls, child_tid)
 * Child simply sets *done_ptr = 1 and invokes SYS_exit (93). */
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
        /* Child path: mark done and SYS_exit(0) */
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

int main(void) {
    /* Enable U-mode rdcycle and clear kernel clone_prof ring buffer */
    dump_kernel_prof();

    /* 1. Measure baseline syscalls used inside musl pthread_create */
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
        printf("=== BASELINE SYSCALLS (avg over 10) ===\n");
        printf("SYS_getpid:          %llu cyc\n", (unsigned long long)((t1 - t0) / 10));
        printf("SYS_rt_sigprocmask:  %llu cyc\n", (unsigned long long)((t3 - t2) / 10));
    }

    /* Pre-allocate & pre-fault 5 stacks of 256 KiB */
    size_t st_sz = 256 * 1024;
    void *stacks[5];
    for (int i = 0; i < 5; i++) {
        stacks[i] = mmap(NULL, st_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        prefault(stacks[i], st_sz);
    }

    /* 2. musl pthread_create (pre-faulted custom stack, 5 runs) */
    printf("\n=== TEST A: musl pthread_create (pre-faulted 256KiB stack) ===\n");
    for (int i = 0; i < 5; i++) {
        pthread_t tid;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setstack(&attr, stacks[i], st_sz);
        g_done = 0;
        uint64_t t0 = rdcycle();
        int rc = pthread_create(&tid, &attr, noop_thread, NULL);
        uint64_t t1 = rdcycle();
        pthread_attr_destroy(&attr);
        while (!g_done) sched_yield();
        uint64_t t2 = rdcycle();
        if (rc == 0) pthread_join(tid, NULL);
        printf("  run%d: pthread_create=%llu cyc | create+run_to_done=%llu cyc\n",
               i, (unsigned long long)(t1 - t0), (unsigned long long)(t2 - t0));
    }

    /* 3. musl pthread_create (default stack: mmap + mprotect guard page, 3 runs) */
    printf("\n=== TEST B: musl pthread_create (default stack: mmap + guard mprotect) ===\n");
    for (int i = 0; i < 3; i++) {
        pthread_t tid;
        g_done = 0;
        uint64_t t0 = rdcycle();
        int rc = pthread_create(&tid, NULL, noop_thread, NULL);
        uint64_t t1 = rdcycle();
        while (!g_done) sched_yield();
        uint64_t t2 = rdcycle();
        if (rc == 0) pthread_join(tid, NULL);
        printf("  run%d: pthread_create=%llu cyc | create+run_to_done=%llu cyc\n",
               i, (unsigned long long)(t1 - t0), (unsigned long long)(t2 - t0));
    }

    /* 4. Raw SYS_clone (220) bypassing musl completely (4 runs) */
    printf("\n=== TEST C: Raw SYS_clone (220) (bypassing musl, pre-faulted stack) ===\n");
    for (int i = 0; i < 4; i++) {
        g_done = 0;
        void *sp_top = (void *)(((uintptr_t)stacks[i] + st_sz - 64) & ~15ULL);
        uint64_t t0 = rdcycle();
        long ctid = raw_clone_noop(sp_top, &g_done);
        uint64_t t1 = rdcycle();
        while (!g_done) sched_yield();
        uint64_t t2 = rdcycle();
        printf("  run%d: raw_sys_clone=%llu cyc (tid=%ld) | clone+run_to_done=%llu cyc\n",
               i, (unsigned long long)(t1 - t0), ctid, (unsigned long long)(t2 - t0));
    }

    printf("\n=== KERNEL [clone_prof] BREAKDOWN DUMP ===\n");
    fflush(stdout);
    dump_kernel_prof();
    return 0;
}
