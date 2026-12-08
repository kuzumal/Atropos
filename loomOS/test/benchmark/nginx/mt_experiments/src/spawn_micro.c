#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <unistd.h>
#include "seg_iso.h"

static inline uint64_t rdc(void) { uint64_t c; __asm__ volatile("rdcycle %0" : "=r"(c)); return c; }
static volatile int g_done = 0;
static volatile uint64_t g_child_ts = 0;
static void *empty_fn(void *arg) { (void)arg; g_child_ts = rdc(); g_done = 1; return NULL; }

int main(void) {
    seg_sys_reset_stats(); /* enables scounteren */

    /* 1. Demand page-fault cost (32 x 4KiB pages) */
    uint64_t t0 = rdc();
    char *p = mmap(NULL, 64 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint64_t t1 = rdc();
    for (int i = 0; i < 32; i++) p[i * 4096] = (char)i;
    uint64_t t2 = rdc();

    /* 2. epoll_create1 + close cost */
    uint64_t t3 = rdc();
    int ep = epoll_create1(0);
    uint64_t t4 = rdc();
    close(ep);

    /* 3. Bare pthread_create with pre-faulted stack (no demand fault) */
    char *stk = mmap(NULL, 256 * 1024, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    for (int i = 0; i < 64; i++) stk[i * 4096] = 0; /* pre-fault entire stack */
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstack(&attr, stk, 256 * 1024);
    pthread_t tid;
    g_done = 0;
    uint64_t t5 = rdc();
    pthread_create(&tid, &attr, empty_fn, NULL);
    uint64_t t6 = rdc();
    while (!g_done) sched_yield();
    uint64_t t7 = rdc();
    pthread_join(tid, NULL);
    pthread_attr_destroy(&attr);

    /* 4. Bare pthread_create with COLD stack (like nginx_mt) */
    char *stk2 = mmap(NULL, 256 * 1024, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    pthread_attr_init(&attr);
    pthread_attr_setstack(&attr, stk2, 256 * 1024);
    g_done = 0;
    uint64_t t8 = rdc();
    pthread_create(&tid, &attr, empty_fn, NULL);
    uint64_t t9 = rdc();
    while (!g_done) sched_yield();
    uint64_t t10 = rdc();
    pthread_join(tid, NULL);
    pthread_attr_destroy(&attr);

    /* 5. Single SYS_SEG_CTL (set_slot) syscall cost */
    uint64_t t11 = rdc();
    for (int i = 0; i < 10; i++) seg_sys_set_slot(0, 0x10000, 0x1000, SEG_PERM_RX);
    uint64_t t12 = rdc();
    seg_sys_clear_all();

    printf("=== LOOMOS MICRO-COST BREAKDOWN (cycles) ===\n");
    printf("mmap(256KB):              %llu\n", (unsigned long long)(t1 - t0));
    printf("32 demand page faults:    %llu (avg=%llu cycles/4KB-page)\n",
           (unsigned long long)(t2 - t1), (unsigned long long)((t2 - t1) / 32));
    printf("epoll_create1:            %llu\n", (unsigned long long)(t4 - t3));
    printf("bare pthread_create(warm):create=%llu sched_to_entry=%llu total_to_done=%llu\n",
           (unsigned long long)(t6 - t5), (unsigned long long)(g_child_ts > t6 ? g_child_ts - t6 : 0),
           (unsigned long long)(t7 - t5));
    printf("bare pthread_create(cold):create=%llu total_to_done=%llu\n",
           (unsigned long long)(t9 - t8), (unsigned long long)(t10 - t8));
    printf("10x SYS_SEG_CTL set_slot: %llu (avg=%llu cycles/syscall)\n",
           (unsigned long long)(t12 - t11), (unsigned long long)((t12 - t11) / 10));
    return 0;
}
