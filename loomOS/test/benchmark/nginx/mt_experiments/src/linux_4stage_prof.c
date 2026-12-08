/*
 * linux_4stage_prof.c — Four-Stage Memory Allocation Breakdown of pthread_create on Linux 6.6
 *   Stage 1: Allocate VA range (划 VA)
 *   Stage 2: Allocate physical page frames (分物理页: pure buddy/PCP alloc vs zeroing + memcg)
 *   Stage 3: Map pages & set PTE permissions (逐页改 PTE 权限)
 *   Stage 4: TLB synchronization / cross-core TLB shootdown (跨核刷 TLB)
 *
 * Covers BOTH:
 *   - Kernel Stack (CONFIG_VMAP_STACK, 16 KiB = 4 pages: cache miss vs cache hit)
 *   - User Stack (musl default 128 KiB + 4 KiB guard: mmap + mprotect + demand faults + mprotect/munmap shootdown)
 * across BOTH 4-core SMP and CPU0-pinned modes, with zero UART IRQ interference during timing.
 */

#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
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

static inline void prof_sentinel(uint64_t magic, uint64_t arg1) {
    register uint64_t a0 __asm__("a0") = magic;
    register uint64_t a1 __asm__("a1") = arg1;
    register uint64_t a2 __asm__("a2") = 0;
    register uint64_t a3 __asm__("a3") = 0;
    register uint64_t a4 __asm__("a4") = 0;
    register uint64_t a7 __asm__("a7") = 220;
    __asm__ __volatile__("ecall"
                         : "+r"(a0)
                         : "r"(a1), "r"(a2), "r"(a3), "r"(a4), "r"(a7)
                         : "memory");
}

static inline void prof_begin(uint32_t tag) { prof_sentinel(0xDEADc101ULL, tag); }
static inline void prof_end(uint64_t dt)    { prof_sentinel(0xDEADc102ULL, dt); }
static inline void prof_dump(void)          { prof_sentinel(0xDEADc10eULL, 0); }

static volatile int g_done = 0;
static volatile int g_release = 0;

static void *noop_fn(void *arg) {
    (void)arg;
    __atomic_store_n(&g_done, 1, __ATOMIC_RELEASE);
    return NULL;
}

static void *barrier_fn(void *arg) {
    (void)arg;
    while (!__atomic_load_n(&g_release, __ATOMIC_ACQUIRE))
        sched_yield();
    return NULL;
}

/* Measure full 4-stage lifecycle of a user-stack region (exact musl layout:
 * PROT_NONE mmap(guard+stack) -> mprotect(RW, stack) -> touch N pages ->
 * mprotect(RO, N pages) [already mapped!] -> munmap(guard+stack)). */
static void run_user_stack_n_pages(uint32_t base_tag, int npages) {
    size_t guard = 4096;
    size_t stack_sz = 128 * 1024; /* 32 pages, musl default */
    size_t total_sz = guard + stack_sz;

    /* A. mmap + mprotect(guard) + demand fault N pages (Stages 1->2->3->4_local) */
    prof_begin(base_tag);
    uint64_t t0 = rdcycle();
    void *p = mmap(NULL, total_sz, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    mprotect((char *)p + guard, stack_sz, PROT_READ | PROT_WRITE);
    volatile uint8_t *sp = (volatile uint8_t *)p + total_sz - 64;
    for (int i = 0; i < npages; i++) {
        sp[-i * 4096] = (uint8_t)(i + 1);
    }
    uint64_t t1 = rdcycle();
    prof_end(t1 - t0);

    /* B. mprotect(PROT_READ) on the already-mapped N pages (Stage 3 PTE modify + Stage 4 remote TLB shootdown!) */
    void *mapped_start = (char *)p + total_sz - (size_t)npages * 4096;
    prof_begin(base_tag + 1);
    uint64_t t2 = rdcycle();
    mprotect(mapped_start, (size_t)npages * 4096, PROT_READ);
    uint64_t t3 = rdcycle();
    prof_end(t3 - t2);

    /* C. munmap(total_sz) tearing down the mapped N pages (PTE clear + Stage 4 remote TLB shootdown!) */
    prof_begin(base_tag + 2);
    uint64_t t4 = rdcycle();
    munmap(p, total_sz);
    uint64_t t5 = rdcycle();
    prof_end(t5 - t4);
}

static void run_pthread_mode(uint32_t seq_tag, uint32_t burst_tag, uint32_t join_tag, int n_burst) {
    /* 1. Sequential default-stack pthread_create (4 runs) + timed join/munmap */
    for (int i = 0; i < 4; i++) {
        pthread_t tid;
        __atomic_store_n(&g_done, 0, __ATOMIC_RELAXED);
        prof_begin(seq_tag);
        uint64_t t0 = rdcycle();
        int rc = pthread_create(&tid, NULL, noop_fn, NULL);
        uint64_t t1 = rdcycle();
        prof_end(t1 - t0);

        while (!__atomic_load_n(&g_done, __ATOMIC_ACQUIRE))
            sched_yield();
        if (rc == 0) {
            if (i >= 2) {
                prof_begin(join_tag);
                uint64_t j0 = rdcycle();
                pthread_join(tid, NULL);
                uint64_t j1 = rdcycle();
                prof_end(j1 - j0);
            } else {
                pthread_join(tid, NULL);
            }
        }
        usleep(2000);
    }

    /* 2. Burst concurrent default-stack pthread_create (forces VMAP_STACK miss!) */
    pthread_t tids[6];
    __atomic_store_n(&g_release, 0, __ATOMIC_RELAXED);
    for (int i = 0; i < n_burst; i++) {
        prof_begin(burst_tag);
        uint64_t t0 = rdcycle();
        int rc = pthread_create(&tids[i], NULL, barrier_fn, NULL);
        uint64_t t1 = rdcycle();
        prof_end(t1 - t0);
        (void)rc;
    }
    __atomic_store_n(&g_release, 1, __ATOMIC_RELEASE);
    for (int i = 0; i < n_burst; i++)
        pthread_join(tids[i], NULL);
    usleep(3000);
}

int main(void) {
    /* Let boot UART FIFO drain so CPU0 has zero UART IRQ interference */
    usleep(50000);
    prof_dump(); /* enables rdcycle on all 4 CPUs + clears ring buffer */

    /* === MODE 1: 4-CORE SMP (unpinned) === */
    /* tags: 10=SMP_SEQ, 11=SMP_BURST, 12=SMP_JOIN */
    run_pthread_mode(10, 11, 12, 5);

    /* Keep one idle sibling thread alive on another core so mm_cpumask spans >1 CPU
     * during our 4-page & 32-page user-stack 4-stage microbenchmarks (tags 30..35) */
    {
        pthread_t helper;
        __atomic_store_n(&g_release, 0, __ATOMIC_RELAXED);
        pthread_create(&helper, NULL, barrier_fn, NULL);
        usleep(2000);
        /* 4 pages (16 KiB, matches Linux kernel stack size!): tags 30=alloc+pf, 31=mprot, 32=munmap */
        run_user_stack_n_pages(30, 4);
        run_user_stack_n_pages(30, 4);
        /* 32 pages (128 KiB, full musl default user stack!): tags 33=alloc+pf, 34=mprot, 35=munmap */
        run_user_stack_n_pages(33, 32);
        __atomic_store_n(&g_release, 1, __ATOMIC_RELEASE);
        pthread_join(helper, NULL);
        usleep(3000);
    }

    /* === MODE 2: PINNED CPU0 (mirrors LoomOS BSP pinning) === */
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(0, &set);
    sched_setaffinity(0, sizeof(set), &set);
    usleep(5000);

    /* tags: 20=PIN0_SEQ, 21=PIN0_BURST, 22=PIN0_JOIN */
    run_pthread_mode(20, 21, 22, 5);
    /* Pinned 4-page user stack: tags 40=alloc+pf, 41=mprot, 42=munmap */
    run_user_stack_n_pages(40, 4);

    printf("\n=== 4STAGE_DUMP_START ===\n");
    fflush(stdout);
    usleep(40000);
    prof_dump();
    usleep(40000);
    printf("=== 4STAGE_ALL_DONE ===\n");
    fflush(stdout);
    return 0;
}
