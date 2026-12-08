/*
 * Atropos Multi-Threaded Nginx Worker Isolation + Pre-Warming Pool (ngx_mt_seg_pool.c)
 *
 * ERIM_MT_POOL (env or /tmp/erim_mt_pool):
 *   0 = Cold baseline (mmap arena/stack, clone_cycle, init_process all on critical path)
 *   1 = Pre-pooled & pre-faulted Arena + Stack + pre-cloned ngx_cycle (init_process on path, 0 faults)
 *   2 = Full Worker Context Pool (Arena + Stack + ngx_cycle + connections/events/epoll all pre-built)
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>
#include <ngx_mt_seg.h>

#include <elf.h>
#include <fcntl.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <openssl/crypto.h>

#include "seg_iso.h"

#ifndef SEG_OP_GET_CTX_SWITCHES
#define SEG_OP_GET_CTX_SWITCHES 7ULL
#endif

extern void ngx_epoll_detach_tls(int *out_ep, void **out_evlist, ngx_uint_t *out_nevents);
extern void ngx_epoll_attach_tls(int in_ep, void *in_evlist, ngx_uint_t in_nevents);

static inline uint64_t ngx_mt_rdcycle(void) {
    uint64_t c;
    __asm__ __volatile__("rdcycle %0" : "=r"(c));
    return c;
}

static inline long ngx_mt_get_ctx_switches(void) {
    return seg_syscall(SEG_OP_GET_CTX_SWITCHES, 0, 0, 0, 0);
}

static inline uint64_t ngx_mt_sys_brk(uint64_t addr) {
    register uint64_t a0 __asm__("a0") = addr;
    register uint64_t a7 __asm__("a7") = 214; /* SYS_brk on riscv64 */
    __asm__ __volatile__("ecall" : "+r"(a0) : "r"(a7) : "memory");
    return a0;
}

/* ============================================================================
 * Per-Worker Contiguous Segregated Free-List + Bump Arena Allocator
 * ============================================================================ */

#define ARENA_MAGIC    0xA705A8E0A110C001ULL
#define ARENA_NCLASSES 16  /* 32B .. 1MiB (2^5 .. 2^20) */
#define ARENA_MIN_SHIFT 5  /* 32 bytes */

typedef struct arena_blk_hdr {
    uint64_t magic;
    uint32_t cls;
    uint32_t flags;
    struct arena_blk_hdr *next_free;
    uint64_t pad;
} arena_blk_hdr_t; /* 32 bytes */

typedef struct {
    uint64_t secret_canary;
    int      worker_id;
    int      use_lock;
    volatile int lock;
    uintptr_t base;
    size_t    size;
    size_t    bump;
    uint64_t  alloc_cnt;
    uint64_t  free_cnt;
    arena_blk_hdr_t *free_list[ARENA_NCLASSES];
    arena_blk_hdr_t *page_free_list[ARENA_NCLASSES];
} ngx_mt_arena_t;

static ngx_mt_arena_t *g_master_shared_arena = NULL;
static void           *g_master_private_vault = NULL;
static ngx_mt_arena_t *g_worker_arenas[NGX_MT_MAX_WORKERS];
static void           *g_worker_stacks[NGX_MT_MAX_WORKERS];
static pthread_t       g_worker_tids[NGX_MT_MAX_WORKERS];

/* Pre-warmed worker pool state (POOL >= 1 / 2) */
static int             ngx_mt_pool_level = 0;
static int             ngx_mt_exit_after_spawn = 0;
static ngx_cycle_t    *g_worker_cycles[NGX_MT_MAX_WORKERS];
static int             g_worker_ep[NGX_MT_MAX_WORKERS];
static void           *g_worker_evlist[NGX_MT_MAX_WORKERS];
static ngx_uint_t      g_worker_nevents[NGX_MT_MAX_WORKERS];
static uint64_t        g_prewarm_cycles = 0;

/* Thread-local active arena pointer (NULL -> fallback to system malloc) */
static __thread ngx_mt_arena_t *t_cur_arena = NULL;
static __thread int             t_worker_id = -1;

/* Shared state visible across Master & Workers */
int ngx_mt_mode = NGX_MT_MODE_FORK;
int ngx_mt_sectest = 0;
int ngx_mt_num_workers = 0;

/* Shared shm & ELF segment bounds for Worker hardware SegmentTable */
static uintptr_t g_elf_rx_base = 0, g_elf_rx_len = 0;
static uintptr_t g_elf_rw_base = 0, g_elf_rw_len = 0;
static uintptr_t g_brk_base = 0,    g_brk_end = 0;
static uintptr_t g_shm_base = 0;
static size_t    g_shm_len  = 0;

/* Synchronization & timing metrics */
static uint64_t  g_spawn_t0 = 0;
static uint64_t  g_spawn_cycles = 0;
static volatile int g_mt_workers_ready = 0;
static volatile int g_mt_all_workers_launched = 0;
static volatile int *g_fork_ready_cnt = NULL;
static volatile uint64_t g_worker_reqs[NGX_MT_MAX_WORKERS];

/* Cross-worker security self-test state */
static __thread sigjmp_buf t_sec_jmp;
static __thread volatile int t_sec_caught_sig = 0;

static void arena_lock(ngx_mt_arena_t *a) {
    if (!a->use_lock) return;
    while (__sync_lock_test_and_set(&a->lock, 1)) {
        __asm__ __volatile__("" ::: "memory");
    }
}

static void arena_unlock(ngx_mt_arena_t *a) {
    if (!a->use_lock) return;
    __sync_lock_release(&a->lock);
}

static ngx_mt_arena_t *arena_create(size_t size, int worker_id, int use_lock) {
    void *mem = mmap(NULL, size, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) {
        return NULL;
    }
    ngx_mt_arena_t *a = (ngx_mt_arena_t *)mem;
    memset(a, 0, sizeof(*a));
    a->secret_canary = 0x5EC0000000000000ULL | (uint64_t)(worker_id + 1);
    a->worker_id = worker_id;
    a->use_lock  = use_lock;
    a->base = (uintptr_t)mem;
    a->size = size;
    a->bump = 4096; /* First 4 KiB reserved for header + canary */
    return a;
}

static void prefault_pages(void *base, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)base;
    for (size_t off = 0; off < len; off += 4096) {
        p[off] = 0;
    }
}

static int size_to_class(size_t sz) {
    size_t cap = (1ULL << ARENA_MIN_SHIFT);
    for (int c = 0; c < ARENA_NCLASSES; c++) {
        if (sz <= cap) return c;
        cap <<= 1;
    }
    return -1;
}

static void *arena_alloc_from(ngx_mt_arena_t *a, size_t size, size_t align) {
    if (size == 0) size = 1;
    if (align < 32) align = 32;
    size_t need = size;
    if (align > 32) need += align;

    int cls = size_to_class(need);
    arena_blk_hdr_t *hdr = NULL;

    arena_lock(a);
    if (cls >= 0 && a->free_list[cls] != NULL) {
        hdr = a->free_list[cls];
        a->free_list[cls] = hdr->next_free;
        hdr->next_free = NULL;
    } else {
        size_t cap = (cls >= 0) ? (1ULL << (ARENA_MIN_SHIFT + cls))
                                : ((need + 4095ULL) & ~4095ULL);
        size_t off = (a->bump + 31ULL) & ~31ULL;
        size_t total = sizeof(arena_blk_hdr_t) + cap;
        if (off + total <= a->size) {
            hdr = (arena_blk_hdr_t *)(a->base + off);
            hdr->magic = ARENA_MAGIC;
            hdr->cls   = (cls >= 0) ? (uint32_t)cls : (uint32_t)(0x80000000U | (uint32_t)(cap >> 12));
            hdr->flags = 0;
            hdr->next_free = NULL;
            a->bump = off + total;
        }
    }
    if (hdr) a->alloc_cnt++;
    arena_unlock(a);

    if (!hdr) return NULL;
    return (void *)(hdr + 1);
}

static void arena_free_ptr(ngx_mt_arena_t *a, void *ptr) {
    if (!ptr || !a) return;
    uintptr_t p = (uintptr_t)ptr;
    if (p < a->base + 4096 || p >= a->base + a->size) {
        return;
    }
    arena_blk_hdr_t *hdr = ((arena_blk_hdr_t *)ptr) - 1;
    if (hdr->magic != ARENA_MAGIC) return;

    arena_lock(a);
    if ((hdr->cls & 0x80000000U) == 0 && hdr->cls < ARENA_NCLASSES) {
        if (hdr->flags == 1) {
            hdr->next_free = a->page_free_list[hdr->cls];
            a->page_free_list[hdr->cls] = hdr;
        } else {
            hdr->next_free = a->free_list[hdr->cls];
            a->free_list[hdr->cls] = hdr;
        }
    }
    a->free_cnt++;
    arena_unlock(a);
}

static size_t arena_block_cap(arena_blk_hdr_t *hdr) {
    if ((hdr->cls & 0x80000000U) == 0) {
        return 1ULL << (ARENA_MIN_SHIFT + hdr->cls);
    }
    return ((size_t)(hdr->cls & 0x7FFFFFFFU)) << 12;
}

void *ngx_mt_arena_alloc(size_t size) {
    if (t_cur_arena != NULL) {
        void *p = arena_alloc_from(t_cur_arena, size, 32);
        if (p) return p;
    }
    return malloc(size);
}

void *ngx_mt_arena_memalign(size_t alignment, size_t size) {
    if (t_cur_arena != NULL) {
        if (alignment <= 32) {
            void *p = arena_alloc_from(t_cur_arena, size, 32);
            if (p) return p;
        } else {
            ngx_mt_arena_t *a = t_cur_arena;
            int cls = size_to_class(size);
            void *res = NULL;
            arena_lock(a);
            if (cls >= 0 && alignment <= 4096 && a->page_free_list[cls] != NULL) {
                arena_blk_hdr_t *hdr = a->page_free_list[cls];
                a->page_free_list[cls] = hdr->next_free;
                hdr->next_free = NULL;
                a->alloc_cnt++;
                res = (void *)(hdr + 1);
            } else {
                size_t cap = (cls >= 0) ? (1ULL << (ARENA_MIN_SHIFT + cls))
                                        : ((size + 4095ULL) & ~4095ULL);
                size_t req_align = (alignment <= 4096) ? 4096 : alignment;
                size_t hdr_sz = sizeof(arena_blk_hdr_t);
                size_t payload_off = (a->bump + hdr_sz + req_align - 1) & ~(req_align - 1);
                size_t end_off = (payload_off + cap + 31ULL) & ~31ULL;
                if (end_off <= a->size) {
                    arena_blk_hdr_t *hdr = (arena_blk_hdr_t *)(a->base + payload_off - hdr_sz);
                    hdr->magic = ARENA_MAGIC;
                    hdr->cls   = (cls >= 0 && alignment <= 4096)
                                     ? (uint32_t)cls
                                     : (0x80000000U | (uint32_t)((cap + 4095ULL) >> 12));
                    hdr->flags = 1;
                    hdr->next_free = NULL;
                    a->bump = end_off;
                    a->alloc_cnt++;
                    res = (void *)(a->base + payload_off);
                }
            }
            arena_unlock(a);
            if (res) return res;
        }
    }
    void *p = NULL;
    if (posix_memalign(&p, alignment, size) != 0) return NULL;
    return p;
}

void *ngx_mt_arena_realloc(void *ptr, size_t size) {
    if (!ptr) return ngx_mt_arena_alloc(size);
    if (size == 0) {
        ngx_mt_arena_free(ptr);
        return NULL;
    }
    if (t_cur_arena != NULL) {
        uintptr_t p = (uintptr_t)ptr;
        if (p >= t_cur_arena->base + 4096 && p < t_cur_arena->base + t_cur_arena->size) {
            arena_blk_hdr_t *hdr = ((arena_blk_hdr_t *)ptr) - 1;
            if (hdr->magic == ARENA_MAGIC) {
                size_t old_cap = arena_block_cap(hdr);
                if (size <= old_cap) return ptr;
                void *np = ngx_mt_arena_alloc(size);
                if (!np) return NULL;
                memcpy(np, ptr, old_cap);
                arena_free_ptr(t_cur_arena, ptr);
                return np;
            }
        }
        if (g_master_shared_arena &&
            p >= g_master_shared_arena->base + 4096 &&
            p < g_master_shared_arena->base + g_master_shared_arena->size) {
            arena_blk_hdr_t *hdr = ((arena_blk_hdr_t *)ptr) - 1;
            size_t old_cap = (hdr->magic == ARENA_MAGIC) ? arena_block_cap(hdr) : size;
            void *np = ngx_mt_arena_alloc(size);
            if (!np) return NULL;
            memcpy(np, ptr, old_cap < size ? old_cap : size);
            return np;
        }
    }
    return realloc(ptr, size);
}

void ngx_mt_arena_free(void *ptr) {
    if (!ptr) return;
    uintptr_t p = (uintptr_t)ptr;
    if (t_cur_arena != NULL) {
        if (p >= t_cur_arena->base + 4096 && p < t_cur_arena->base + t_cur_arena->size) {
            arena_free_ptr(t_cur_arena, ptr);
            return;
        }
        if (g_master_shared_arena &&
            p >= g_master_shared_arena->base &&
            p < g_master_shared_arena->base + g_master_shared_arena->size) {
            return;
        }
        if (t_worker_id >= 0) return;
    }
    if (g_master_shared_arena &&
        p >= g_master_shared_arena->base + 4096 &&
        p < g_master_shared_arena->base + g_master_shared_arena->size) {
        arena_free_ptr(g_master_shared_arena, ptr);
        return;
    }
    free(ptr);
}

int ngx_mt_in_worker_arena(void) {
    return (t_worker_id >= 0);
}

static void *ossl_arena_malloc(size_t num, const char *file, int line) {
    (void)file; (void)line;
    return ngx_mt_arena_alloc(num);
}

static void *ossl_arena_realloc(void *addr, size_t num, const char *file, int line) {
    (void)file; (void)line;
    return ngx_mt_arena_realloc(addr, num);
}

static void ossl_arena_free(void *addr, const char *file, int line) {
    (void)file; (void)line;
    ngx_mt_arena_free(addr);
}

/* ============================================================================
 * Master Initialization & ELF Segment Discovery
 * ============================================================================ */

extern char __executable_start[];
extern char _edata[];
extern char _end[];

static void discover_elf_segments(void) {
    unsigned long phdr_addr = getauxval(AT_PHDR);
    unsigned long phnum     = getauxval(AT_PHNUM);
    unsigned long phent     = getauxval(AT_PHENT);

    if (phdr_addr && phnum && phent == sizeof(Elf64_Phdr)) {
        const Elf64_Phdr *ph = (const Elf64_Phdr *)phdr_addr;
        for (unsigned long i = 0; i < phnum; i++) {
            if (ph[i].p_type != PT_LOAD) continue;
            uintptr_t start = (uintptr_t)(ph[i].p_vaddr & ~4095ULL);
            uintptr_t end   = (uintptr_t)((ph[i].p_vaddr + ph[i].p_memsz + 4095ULL) & ~4095ULL);
            if ((ph[i].p_flags & PF_X) && g_elf_rx_len == 0) {
                g_elf_rx_base = start;
                g_elf_rx_len  = end - start;
            } else if ((ph[i].p_flags & PF_W) && g_elf_rw_len == 0) {
                g_elf_rw_base = start;
                g_elf_rw_len  = end - start;
            }
        }
    }
    if (g_elf_rx_len == 0) {
        g_elf_rx_base = (uintptr_t)__executable_start;
        g_elf_rx_len  = ((uintptr_t)_edata - g_elf_rx_base + 4095ULL) & ~4095ULL;
    }
    if (g_elf_rw_len == 0) {
        g_elf_rw_base = (uintptr_t)__executable_start;
        g_elf_rw_len  = ((uintptr_t)_end - g_elf_rw_base + 4095ULL) & ~4095ULL;
    }
}

static int read_int_env_or_file(const char *env_name, const char *path, int def_val) {
    const char *e = getenv(env_name);
    if (e && e[0] >= '0' && e[0] <= '9') {
        return atoi(e);
    }
    int fd = open(path, O_RDONLY);
    if (fd >= 0) {
        char buf[16];
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n > 0) {
            buf[n] = '\0';
            if (buf[0] >= '0' && buf[0] <= '9')
                return atoi(buf);
        }
    }
    return def_val;
}

extern char **environ;

static void relocate_environ_to_shared_arena(void) {
    if (!environ || !g_master_shared_arena) return;
    size_t n = 0;
    while (environ[n] != NULL) n++;
    char **new_env = (char **)ngx_mt_arena_alloc((n + 1) * sizeof(char *));
    if (!new_env) return;
    for (size_t i = 0; i < n; i++) {
        size_t len = strlen(environ[i]) + 1;
        char *s = (char *)ngx_mt_arena_alloc(len);
        if (s) {
            memcpy(s, environ[i], len);
            new_env[i] = s;
        } else {
            new_env[i] = environ[i];
        }
    }
    new_env[n] = NULL;
    environ = new_env;
}

void ngx_mt_init_master(void) {
    ngx_mt_mode       = read_int_env_or_file("ERIM_MT_MODE", "/tmp/erim_mt_mode", NGX_MT_MODE_FORK);
    ngx_mt_sectest    = read_int_env_or_file("ERIM_MT_SECTEST", "/tmp/erim_mt_sectest", 0);
    ngx_mt_pool_level = read_int_env_or_file("ERIM_MT_POOL", "/tmp/erim_mt_pool", 0);
    ngx_mt_exit_after_spawn = read_int_env_or_file("ERIM_MT_EXIT_SPAWN", "/tmp/erim_mt_exit_spawn", 0);

    seg_sys_reset_stats();
    discover_elf_segments();
    g_brk_base = (uintptr_t)ngx_mt_sys_brk(0) & ~4095ULL;

    g_fork_ready_cnt = (volatile int *)mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                                            MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (g_fork_ready_cnt && g_fork_ready_cnt != MAP_FAILED) {
        *g_fork_ready_cnt = 0;
    } else {
        g_fork_ready_cnt = NULL;
    }

    if (ngx_mt_mode == NGX_MT_MODE_PTHREAD || ngx_mt_mode == NGX_MT_MODE_SEG_ISO) {
        g_master_private_vault = mmap(NULL, NGX_MT_VAULT_SIZE, PROT_READ | PROT_WRITE,
                                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (g_master_private_vault != MAP_FAILED) {
            *(volatile uint64_t *)g_master_private_vault = 0xAA55A5A5DEADBEEFULL;
        }

        g_master_shared_arena = arena_create(NGX_MT_MASTER_ARENA_SZ, -1, 1);
        t_cur_arena = g_master_shared_arena;
        t_worker_id = -1;
        relocate_environ_to_shared_arena();

        CRYPTO_set_mem_functions(ossl_arena_malloc, ossl_arena_realloc, ossl_arena_free);
    }
}

void ngx_mt_register_shm(void *addr, size_t size) {
    if (addr && size > 0 && g_shm_base == 0) {
        g_shm_base = (uintptr_t)addr;
        g_shm_len  = (size + 4095ULL) & ~4095ULL;
    }
}

void ngx_mt_begin_spawn_timer(int n_workers) {
    ngx_mt_num_workers = n_workers;
    if (g_fork_ready_cnt) *g_fork_ready_cnt = 0;
    g_mt_workers_ready = 0;
    g_spawn_t0 = ngx_mt_rdcycle();
}

void ngx_mt_fork_worker_ready(void) {
    if (g_fork_ready_cnt) {
        __sync_fetch_and_add(g_fork_ready_cnt, 1);
    }
}

static void write_spawn_summary(void) {
    char buf[256];
    uint64_t avg = ngx_mt_num_workers ? (g_spawn_cycles / (uint64_t)ngx_mt_num_workers) : 0ULL;
    int n = snprintf(buf, sizeof(buf),
                     "mode=%d pool=%d workers=%d spawn_cycles=%llu avg_worker_cycles=%llu prewarm_cycles=%llu\n",
                     ngx_mt_mode, ngx_mt_pool_level, ngx_mt_num_workers,
                     (unsigned long long)g_spawn_cycles,
                     (unsigned long long)avg,
                     (unsigned long long)g_prewarm_cycles);
    int fd = open("/tmp/nginx_mt_spawn.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0 && n > 0) {
        (void)write(fd, buf, (size_t)n);
        close(fd);
    }
}

void ngx_mt_wait_fork_workers_ready(int n_workers) {
    if (!g_fork_ready_cnt) return;
    while (*g_fork_ready_cnt < n_workers) {
        sched_yield();
    }
    g_spawn_cycles = ngx_mt_rdcycle() - g_spawn_t0;
    write_spawn_summary();
}

/* ============================================================================
 * Per-Worker Hardware Segment Table Installation (Mode 2)
 * ============================================================================ */

static void worker_install_segments(int worker_id, void *stack_base, ngx_mt_arena_t *arena) {
    uintptr_t tp_val = 0;
    __asm__ __volatile__("mv %0, tp" : "=r"(tp_val));

    seg_sys_set_enable(0);
    seg_sys_clear_all();

    seg_sys_set_slot(0, g_elf_rx_base, g_elf_rx_len, SEG_PERM_RX | SEG_PERM_L);
    seg_sys_set_slot(1, g_elf_rw_base, g_elf_rw_len, SEG_PERM_RW | SEG_PERM_L);

    if (g_master_shared_arena) {
        seg_sys_set_slot(2, g_master_shared_arena->base, g_master_shared_arena->size,
                         SEG_PERM_RW | SEG_PERM_L);
    }

    seg_sys_set_slot(3, (uint64_t)(uintptr_t)stack_base, NGX_MT_STACK_SIZE,
                     SEG_PERM_RW | SEG_PERM_L);

    seg_sys_set_slot(4, (uint64_t)arena->base, (uint64_t)arena->size,
                     SEG_PERM_RW | SEG_PERM_L);

    if (g_shm_base && g_shm_len) {
        seg_sys_set_slot(5, (uint64_t)g_shm_base, (uint64_t)g_shm_len, SEG_PERM_RW);
    }

    if (g_brk_end > g_brk_base) {
        seg_sys_set_slot(6, (uint64_t)g_brk_base, (uint64_t)(g_brk_end - g_brk_base),
                         SEG_PERM_RW);
    }

    uintptr_t s_lo = (uintptr_t)stack_base;
    uintptr_t s_hi = s_lo + NGX_MT_STACK_SIZE;
    if (tp_val < s_lo || tp_val >= s_hi) {
        uintptr_t tls_lo = (tp_val - 4096ULL) & ~4095ULL;
        seg_sys_set_slot(7, (uint64_t)tls_lo, 8192ULL, SEG_PERM_RW | SEG_PERM_L);
    }

    seg_sys_set_enable(SEG_CTL_EN | SEG_CTL_TBL_EN);
    (void)worker_id;
}

/* ============================================================================
 * Cross-Worker & Worker->Master Hardware Isolation Security Self-Test
 * ============================================================================ */

static void sec_fault_handler(int sig) {
    t_sec_caught_sig = sig;
    siglongjmp(t_sec_jmp, 1);
}

static void run_cross_worker_sectest(int worker_id, void *stack_base, ngx_mt_arena_t *arena) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = sec_fault_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_NODEFER;
    sigaction(SIGBUS, &sa, NULL);
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGILL, &sa, NULL);

    int peer_id = (ngx_mt_num_workers > 1) ? 1 : 0;
    volatile uint64_t *peer_secret = (volatile uint64_t *)(uintptr_t)g_worker_arenas[peer_id];
    volatile uint64_t *master_vault = (volatile uint64_t *)g_master_private_vault;

    int pass1 = 0, pass2 = 0, pass3 = 0, pass4 = 0, pass5 = 0;

    if (*(volatile uint64_t *)arena->base == (0x5EC0000000000000ULL | (uint64_t)(worker_id + 1))) {
        pass1 = 1;
    }

    struct seg_stats st_before, st_after;
    if (peer_id != worker_id) {
        seg_sys_get_stats(&st_before);
        t_sec_caught_sig = 0;
        if (sigsetjmp(t_sec_jmp, 1) == 0) {
            volatile uint64_t leak = *peer_secret;
            (void)leak;
        } else if (t_sec_caught_sig == SIGBUS || t_sec_caught_sig == SIGSEGV) {
            seg_sys_get_stats(&st_after);
            if (st_after.fault > st_before.fault) pass2 = 1;
        }
        worker_install_segments(worker_id, stack_base, arena);
    }

    if (peer_id != worker_id) {
        seg_sys_get_stats(&st_before);
        t_sec_caught_sig = 0;
        if (sigsetjmp(t_sec_jmp, 1) == 0) {
            *peer_secret = 0xBAD0BEEFULL;
        } else if (t_sec_caught_sig == SIGBUS || t_sec_caught_sig == SIGSEGV) {
            seg_sys_get_stats(&st_after);
            if (st_after.fault > st_before.fault) pass3 = 1;
        }
        worker_install_segments(worker_id, stack_base, arena);
    }

    seg_sys_get_stats(&st_before);
    t_sec_caught_sig = 0;
    if (sigsetjmp(t_sec_jmp, 1) == 0) {
        volatile uint64_t leak = *master_vault;
        (void)leak;
    } else if (t_sec_caught_sig == SIGBUS || t_sec_caught_sig == SIGSEGV) {
        seg_sys_get_stats(&st_after);
        if (st_after.fault > st_before.fault) pass4 = 1;
    }
    worker_install_segments(worker_id, stack_base, arena);

    t_sec_caught_sig = 0;
    if (sigsetjmp(t_sec_jmp, 1) == 0) {
        __asm__ __volatile__("csrw 0x800, %0" :: "r"(0ULL) : "memory");
    } else if (t_sec_caught_sig == SIGILL) {
        pass5 = 1;
    }

    struct seg_stats st;
    memset(&st, 0, sizeof(st));
    seg_sys_get_stats(&st);

    char buf[1024];
    int n = snprintf(buf, sizeof(buf),
        "=== Atropos Multi-Threaded Nginx Cross-Worker Isolation Test (pool=%d) ===\n"
        "[1] Worker 0 own private arena RW: %s (arena=0x%lx)\n"
        "[2] Worker 0 -> Worker 1 private arena READ blocked: %s (peer=0x%lx)\n"
        "[3] Worker 0 -> Worker 1 private arena WRITE blocked: %s (peer=0x%lx)\n"
        "[4] Worker 0 -> Master private vault READ blocked: %s (vault=0x%lx)\n"
        "[5] Worker 0 U-mode usegctl disable blocked (USER_CFG=0): %s\n"
        "[HW] hit=%llu miss=%llu fault=%llu ctx_switches=%ld\n"
        "RESULT: %s (%d/5)\n",
        ngx_mt_pool_level,
        pass1 ? "PASS" : "FAIL", (unsigned long)arena->base,
        pass2 ? "PASS" : "FAIL", (unsigned long)(uintptr_t)peer_secret,
        pass3 ? "PASS" : "FAIL", (unsigned long)(uintptr_t)peer_secret,
        pass4 ? "PASS" : "FAIL", (unsigned long)(uintptr_t)master_vault,
        pass5 ? "PASS" : "FAIL",
        (unsigned long long)st.hit, (unsigned long long)st.miss,
        (unsigned long long)st.fault, ngx_mt_get_ctx_switches(),
        (pass1 && pass2 && pass3 && pass4 && pass5) ? "ALL 5/5 PASSED" : "FAILED",
        pass1 + pass2 + pass3 + pass4 + pass5);

    int fd = open("/tmp/nginx_mt_sectest.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0 && n > 0) {
        (void)write(fd, buf, (size_t)n);
        close(fd);
    }
    (void)write(1, buf, (size_t)n);

    seg_sys_set_enable(0);
    _exit((pass1 && pass2 && pass3 && pass4 && pass5) ? 0 : 1);
}

/* ============================================================================
 * Per-Worker Pre-Warming Pool & Thread Launch
 * ============================================================================ */

typedef struct {
    ngx_cycle_t          *master_cycle;
    int                   worker_id;
    ngx_mt_worker_loop_pt loop_fn;
} worker_start_arg_t;

static worker_start_arg_t g_worker_args[NGX_MT_MAX_WORKERS];

typedef struct {
    uint64_t mmap_arena_cyc;
    uint64_t mmap_stack_cyc;
    uint64_t pthread_create_cyc;
    uint64_t clone_cycle_cyc;
    uint64_t init_process_cyc;
    uint64_t seg_setup_cyc;
    uint64_t arena_bump_bytes;
} worker_prof_t;
static worker_prof_t g_wprof[NGX_MT_MAX_WORKERS];

static ngx_cycle_t *clone_worker_cycle(ngx_cycle_t *mcycle) {
    ngx_cycle_t *wc = (ngx_cycle_t *)ngx_mt_arena_alloc(sizeof(ngx_cycle_t));
    if (!wc) return NULL;
    memcpy(wc, mcycle, sizeof(ngx_cycle_t));

    wc->pool = ngx_create_pool(NGX_CYCLE_POOL_SIZE, mcycle->log);
    if (!wc->pool) return NULL;

    size_t nls = mcycle->listening.nelts;
    if (nls > 0) {
        ngx_listening_t *ls_copy = (ngx_listening_t *)ngx_mt_arena_alloc(
            sizeof(ngx_listening_t) * nls);
        if (!ls_copy) return NULL;
        memcpy(ls_copy, mcycle->listening.elts, sizeof(ngx_listening_t) * nls);
        for (size_t k = 0; k < nls; k++) {
            ls_copy[k].connection = NULL;
        }
        wc->listening.elts = ls_copy;
        wc->listening.pool = wc->pool;
    }

    wc->connections = NULL;
    wc->read_events = NULL;
    wc->write_events = NULL;
    wc->free_connections = NULL;
    wc->free_connection_n = 0;
    wc->reusable_connections_n = 0;
    ngx_queue_init(&wc->reusable_connections_queue);
    wc->files = NULL;
    wc->files_n = 0;

    return wc;
}

static int ngx_mt_prewarm_workers(ngx_cycle_t *master_cycle, int n_workers, int pool_level) {
    uint64_t tp0 = ngx_mt_rdcycle();

    ngx_mt_arena_t *saved_arena   = t_cur_arena;
    ngx_cycle_t    *saved_cycle   = (ngx_cycle_t *)ngx_cycle;
    ngx_uint_t      saved_process = ngx_process;
    ngx_uint_t      saved_worker  = ngx_worker;

    for (int i = 0; i < n_workers; i++) {
        /* 1. Pre-mmap & pre-fault worker's 8 MiB Arena (warm first 512 KiB = 128 pages) */
        g_worker_arenas[i] = arena_create(NGX_MT_ARENA_SIZE, i, 0);
        if (!g_worker_arenas[i]) {
            t_cur_arena = saved_arena;
            return -1;
        }
        prefault_pages((uint8_t *)g_worker_arenas[i] + 4096, 512 * 1024 - 4096);

        /* 2. Pre-mmap & pre-fault worker's 256 KiB Stack (all 64 pages incl. TCB/TLS top) */
        g_worker_stacks[i] = mmap(NULL, NGX_MT_STACK_SIZE, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (g_worker_stacks[i] == MAP_FAILED) {
            t_cur_arena = saved_arena;
            return -1;
        }
        prefault_pages(g_worker_stacks[i], NGX_MT_STACK_SIZE);

        /* 3. Pre-clone ngx_cycle inside Worker i's pre-warmed Arena */
        t_cur_arena = g_worker_arenas[i];
        g_worker_cycles[i] = clone_worker_cycle(master_cycle);
        if (!g_worker_cycles[i]) {
            t_cur_arena = saved_arena;
            return -1;
        }

        /* 4. (POOL=2) Also pre-init connections/events/epoll inside Worker i's Arena */
        if (pool_level >= 2) {
            ngx_cycle   = g_worker_cycles[i];
            ngx_process = NGX_PROCESS_WORKER;
            ngx_worker  = (ngx_uint_t)i;
            for (ngx_uint_t m = 0; g_worker_cycles[i]->modules[m]; m++) {
                if (g_worker_cycles[i]->modules[m]->init_process) {
                    if (g_worker_cycles[i]->modules[m]->init_process(g_worker_cycles[i]) == NGX_ERROR) {
                        t_cur_arena = saved_arena;
                        ngx_cycle   = saved_cycle;
                        ngx_process = saved_process;
                        ngx_worker  = saved_worker;
                        return -1;
                    }
                }
            }
            ngx_epoll_detach_tls(&g_worker_ep[i], &g_worker_evlist[i], &g_worker_nevents[i]);
        }
    }

    t_cur_arena = saved_arena;
    ngx_cycle   = saved_cycle;
    ngx_process = saved_process;
    ngx_worker  = saved_worker;

    g_prewarm_cycles = ngx_mt_rdcycle() - tp0;
    return 0;
}

static void *worker_thread_trampoline(void *raw) {
    worker_start_arg_t *arg = (worker_start_arg_t *)raw;
    int wid = arg->worker_id;

    t_worker_id = wid;
    t_cur_arena = g_worker_arenas[wid];

    ngx_process = NGX_PROCESS_WORKER;
    ngx_worker  = (ngx_uint_t)wid;
    ngx_pid     = (ngx_pid_t)(getpid() * 100 + wid + 1);
    ngx_exiting = 0;

    uint64_t tw0 = ngx_mt_rdcycle();
    ngx_cycle_t *wcycle = NULL;

    if (ngx_mt_pool_level == 0) {
        wcycle = clone_worker_cycle(arg->master_cycle);
        if (!wcycle) return NULL;
        ngx_cycle = wcycle;
    } else {
        /* POOL >= 1: ngx_cycle was pre-cloned into our pre-warmed Arena! */
        wcycle = g_worker_cycles[wid];
        ngx_cycle = wcycle;
    }
    uint64_t tw1 = ngx_mt_rdcycle();
    g_wprof[wid].clone_cycle_cyc = tw1 - tw0;

    if (ngx_mt_pool_level < 2) {
        /* POOL=0 (cold faults) or POOL=1 (pre-warmed arena, 0 page faults!) */
        for (ngx_uint_t i = 0; wcycle->modules[i]; i++) {
            if (wcycle->modules[i]->init_process) {
                if (wcycle->modules[i]->init_process(wcycle) == NGX_ERROR) {
                    return NULL;
                }
            }
        }
    } else {
        /* POOL=2: Connections/events/epoll were pre-built in Master pool;
         * only bind lightweight TLS pointers & empty timer/posted queues! */
        ngx_accept_mutex_held = 0;
        ngx_accept_disabled = 0;
        ngx_queue_init(&ngx_posted_accept_events);
        ngx_queue_init(&ngx_posted_next_events);
        ngx_queue_init(&ngx_posted_events);
        if (ngx_event_timer_init(wcycle->log) == NGX_ERROR) {
            return NULL;
        }
        ngx_epoll_attach_tls(g_worker_ep[wid], g_worker_evlist[wid], g_worker_nevents[wid]);
    }
    uint64_t tw2 = ngx_mt_rdcycle();
    g_wprof[wid].init_process_cyc = tw2 - tw1;
    g_wprof[wid].arena_bump_bytes = g_worker_arenas[wid]->bump;

    while (!g_mt_all_workers_launched) {
        sched_yield();
    }

    uint64_t tw3 = ngx_mt_rdcycle();
    if (ngx_mt_mode == NGX_MT_MODE_SEG_ISO) {
        worker_install_segments(wid, g_worker_stacks[wid], g_worker_arenas[wid]);
    }
    uint64_t tw4 = ngx_mt_rdcycle();
    g_wprof[wid].seg_setup_cyc = tw4 - tw3;

    __sync_fetch_and_add(&g_mt_workers_ready, 1);

    if (ngx_mt_sectest && ngx_mt_mode == NGX_MT_MODE_SEG_ISO) {
        while (g_mt_workers_ready < ngx_mt_num_workers) {
            sched_yield();
        }
        if (wid == 0) {
            run_cross_worker_sectest(wid, g_worker_stacks[wid], g_worker_arenas[wid]);
        } else {
            while (!ngx_terminate && !ngx_quit) {
                sched_yield();
            }
        }
        seg_sys_set_enable(0);
        return NULL;
    }

    arg->loop_fn(wcycle, wid);

    if (ngx_mt_mode == NGX_MT_MODE_SEG_ISO) {
        seg_sys_set_enable(0);
    }
    return NULL;
}

int ngx_mt_start_worker_threads(ngx_cycle_t *master_cycle,
                                int n_workers,
                                ngx_mt_worker_loop_pt loop_fn)
{
    if (n_workers > NGX_MT_MAX_WORKERS) n_workers = NGX_MT_MAX_WORKERS;
    ngx_mt_num_workers = n_workers;
    g_mt_workers_ready = 0;
    g_prewarm_cycles = 0;
    memset(g_wprof, 0, sizeof(g_wprof));

    if (ngx_mt_pool_level >= 1) {
        if (ngx_mt_prewarm_workers(master_cycle, n_workers, ngx_mt_pool_level) != 0) {
            return -1;
        }
        /* All arenas/stacks already exist before the spawn loop starts */
        g_mt_all_workers_launched = 1;
    } else {
        g_mt_all_workers_launched = 0;
    }

    /* Snapshot current process brk end right before spawning workers */
    g_brk_end = ((uintptr_t)ngx_mt_sys_brk(0) + 65535ULL) & ~4095ULL;

    ngx_mt_begin_spawn_timer(n_workers);

    for (int i = 0; i < n_workers; i++) {
        g_worker_reqs[i] = 0;

        uint64_t ts0 = ngx_mt_rdcycle();
        if (ngx_mt_pool_level == 0) {
            g_worker_arenas[i] = arena_create(NGX_MT_ARENA_SIZE, i, 0);
        }
        uint64_t ts1 = ngx_mt_rdcycle();
        if (ngx_mt_pool_level == 0) {
            g_worker_stacks[i] = mmap(NULL, NGX_MT_STACK_SIZE, PROT_READ | PROT_WRITE,
                                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        }
        uint64_t ts2 = ngx_mt_rdcycle();
        if (!g_worker_arenas[i] || g_worker_stacks[i] == MAP_FAILED) {
            return -1;
        }

        g_worker_args[i].master_cycle = master_cycle;
        g_worker_args[i].worker_id    = i;
        g_worker_args[i].loop_fn      = loop_fn;

        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setstack(&attr, g_worker_stacks[i], NGX_MT_STACK_SIZE);

        if (pthread_create(&g_worker_tids[i], &attr, worker_thread_trampoline,
                           &g_worker_args[i]) != 0) {
            pthread_attr_destroy(&attr);
            return -1;
        }
        uint64_t ts3 = ngx_mt_rdcycle();
        pthread_attr_destroy(&attr);

        g_wprof[i].mmap_arena_cyc     = ts1 - ts0;
        g_wprof[i].mmap_stack_cyc     = ts2 - ts1;
        g_wprof[i].pthread_create_cyc = ts3 - ts2;
    }

    g_mt_all_workers_launched = 1;

    while (g_mt_workers_ready < n_workers) {
        sched_yield();
    }
    g_spawn_cycles = ngx_mt_rdcycle() - g_spawn_t0;
    write_spawn_summary();

    {
        char pbuf[2048];
        int off = snprintf(pbuf, sizeof(pbuf),
            "=== WORKER SPAWN BREAKDOWN (mode=%d pool=%d workers=%d total=%llu avg=%llu prewarm=%llu) ===\n",
            ngx_mt_mode, ngx_mt_pool_level, n_workers,
            (unsigned long long)g_spawn_cycles,
            (unsigned long long)(g_spawn_cycles / (uint64_t)n_workers),
            (unsigned long long)g_prewarm_cycles);
        for (int i = 0; i < n_workers; i++) {
            uint64_t sum_i = g_wprof[i].mmap_arena_cyc + g_wprof[i].mmap_stack_cyc +
                             g_wprof[i].pthread_create_cyc + g_wprof[i].clone_cycle_cyc +
                             g_wprof[i].init_process_cyc + g_wprof[i].seg_setup_cyc;
            off += snprintf(pbuf + off, sizeof(pbuf) - (size_t)off,
                "w%d: mmap_arena=%llu mmap_stack=%llu pthread_create=%llu clone_cycle=%llu "
                "init_or_attach=%llu seg_setup=%llu accounted=%llu arena_used_B=%llu\n",
                i,
                (unsigned long long)g_wprof[i].mmap_arena_cyc,
                (unsigned long long)g_wprof[i].mmap_stack_cyc,
                (unsigned long long)g_wprof[i].pthread_create_cyc,
                (unsigned long long)g_wprof[i].clone_cycle_cyc,
                (unsigned long long)g_wprof[i].init_process_cyc,
                (unsigned long long)g_wprof[i].seg_setup_cyc,
                (unsigned long long)sum_i,
                (unsigned long long)g_wprof[i].arena_bump_bytes);
        }
        int fd = open("/tmp/nginx_mt_breakdown.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd >= 0 && off > 0) { (void)write(fd, pbuf, (size_t)off); close(fd); }
        (void)write(1, pbuf, (size_t)off);
    }
    if (ngx_mt_exit_after_spawn) {
        _exit(0);
    }
    return 0;
}

void ngx_mt_note_request(void) {
    if (t_worker_id >= 0 && t_worker_id < NGX_MT_MAX_WORKERS) {
        uint64_t c = ++g_worker_reqs[t_worker_id];
        if ((c & 7ULL) == 0ULL || c == 1ULL) {
            ngx_mt_dump_stats();
        }
    }
}

void ngx_mt_dump_stats(void) {
    struct seg_stats st;
    memset(&st, 0, sizeof(st));
    seg_sys_get_stats(&st);
    long ctx_sw = ngx_mt_get_ctx_switches();

    uint64_t total_reqs = 0;
    for (int i = 0; i < ngx_mt_num_workers; i++) {
        total_reqs += g_worker_reqs[i];
    }
    uint64_t tot = st.hit + st.miss;
    uint64_t hr_x100 = tot ? (st.hit * 10000ULL) / tot : 10000ULL;

    char buf[512];
    int n = snprintf(buf, sizeof(buf),
        "mode=%d pool=%d workers=%d spawn_cycles=%llu total_reqs=%llu "
        "w0_reqs=%llu w1_reqs=%llu w2_reqs=%llu "
        "hw_hit=%llu hw_miss=%llu hit_rate_x100=%llu hw_refill=%llu hw_spill=%llu "
        "hw_fault=%llu seg_ctx_switches=%ld\n",
        ngx_mt_mode, ngx_mt_pool_level, ngx_mt_num_workers,
        (unsigned long long)g_spawn_cycles,
        (unsigned long long)total_reqs,
        (unsigned long long)g_worker_reqs[0],
        (unsigned long long)g_worker_reqs[1],
        (unsigned long long)g_worker_reqs[2],
        (unsigned long long)st.hit,
        (unsigned long long)st.miss,
        (unsigned long long)hr_x100,
        (unsigned long long)st.refill,
        (unsigned long long)st.spill,
        (unsigned long long)st.fault,
        ctx_sw);

    int fd = open("/tmp/nginx_mt_stats.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0 && n > 0) {
        (void)write(fd, buf, (size_t)n);
        close(fd);
    }
}

void ngx_mt_stop_worker_threads(void) {
    ngx_terminate = 1;
    ngx_mt_dump_stats();
    _exit(0);
}
