/*
 * Per-Request LoomOS Execution Time & Working Set Size (WSS) Profiler (ngx_req_prof.c)
 *
 * Replaces ngx_mt_seg.o in nginx_req_prof.strip.
 * Controlled via /tmp/req_prof_mode (or env REQ_PROF_MODE):
 *   0 = Pure LoomOS 1 GHz timing + exact software WSS (r->pool, arena, TLS, conn; MMP OFF)
 *   1 = Exact byte-level stack high-water mark via 48 KiB sentinel scan (MMP OFF)
 *   2 = Hardware 4 KiB-page DATA-only PLB footprint via AstroposMMP (CTL_EN)
 *   3 = Hardware 4 KiB-page CODE+DATA PLB footprint via AstroposMMP (CTL_EN | CTL_EXEC_EN)
 *
 * Writes detailed per-request & per-handshake records to /tmp/nginx_req_prof.log.
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>
#include <ngx_mt_seg.h>
#include "ngx_req_prof.h"

#include <elf.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <openssl/crypto.h>

#include "mmp.h"

typedef int (*ngx_mt_cipher_fn_t)(void *ctx, unsigned char *out,
                                  const unsigned char *in, size_t len);

static inline uint64_t prof_rdcycle(void) {
    uint64_t c;
    __asm__ __volatile__("rdcycle %0" : "=r"(c));
    return c;
}

static inline uint64_t prof_sys_brk(uint64_t addr) {
    register uint64_t a0 __asm__("a0") = addr;
    register uint64_t a7 __asm__("a7") = 214;
    __asm__ __volatile__("ecall" : "+r"(a0) : "r"(a7) : "memory");
    return a0;
}

/* ============================================================================
 * Per-Worker Arena Allocator with Exact Live-Byte & Per-Request Tracking
 * ============================================================================ */

#define ARENA_MAGIC     0xA705A8E0A110C001ULL
#define ARENA_NCLASSES  16
#define ARENA_MIN_SHIFT 5

typedef struct arena_blk_hdr {
    uint64_t magic;
    uint32_t cls;
    uint32_t flags;
    struct arena_blk_hdr *next_free;
    uint64_t req_size;
} arena_blk_hdr_t;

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
static ngx_mt_arena_t *g_worker_arenas[NGX_MT_MAX_WORKERS];
static void           *g_worker_stacks[NGX_MT_MAX_WORKERS];
static pthread_t       g_worker_tids[NGX_MT_MAX_WORKERS];

static __thread ngx_mt_arena_t *t_cur_arena = NULL;
static __thread int             t_worker_id = -1;

/* Required global symbols for ngx_mt_seg.h */
int ngx_mt_mode = NGX_MT_MODE_PTHREAD;
int ngx_mt_sectest = 0;
int ngx_mt_num_workers = 0;

static int g_prof_mode = 0;
static int g_rdcycle_ok = 0;

/* ELF / memory region bounds */
static uintptr_t g_elf_rx_base = 0, g_elf_rx_len = 0;
static uintptr_t g_elf_rw_base = 0, g_elf_rw_len = 0;
static uintptr_t g_code_base   = 0, g_code_len   = 0;
static uintptr_t g_brk_base    = 0, g_brk_end    = 0;
static uintptr_t g_shm_base    = 0;
static size_t    g_shm_len     = 0;

static volatile int g_mt_workers_ready = 0;
static volatile int g_mt_all_workers_launched = 0;
static volatile uint64_t g_worker_reqs[NGX_MT_MAX_WORKERS];

/* AstroposMMP 4 KiB-page uniform-L3 domain for hardware WSS measurement (modes 2 & 3) */
static mmp_pool_t   g_mmp_pool;
static mmp_domain_t g_mmp_4k_dom;
static int          g_mmp_ready = 0;

/* ============================================================================
 * Page-Set Tracker (up to 512 distinct 4 KiB pages per request/connection)
 * ============================================================================ */

#define PSET_MAX 512

typedef struct {
    uintptr_t pages[PSET_MAX];
    uint32_t  cnt;
} page_set_t;

static inline void pset_reset(page_set_t *ps) {
    ps->cnt = 0;
}

static inline void pset_add_range(page_set_t *ps, const void *ptr, size_t len) {
    if (!ptr || len == 0) return;
    uintptr_t p0 = ((uintptr_t)ptr) & ~4095ULL;
    uintptr_t p1 = (((uintptr_t)ptr) + len + 4095ULL) & ~4095ULL;
    for (uintptr_t p = p0; p < p1; p += 4096ULL) {
        int found = 0;
        for (uint32_t i = 0; i < ps->cnt; i++) {
            if (ps->pages[i] == p) { found = 1; break; }
        }
        if (!found && ps->cnt < PSET_MAX) {
            ps->pages[ps->cnt++] = p;
        }
    }
}

/* ============================================================================
 * Large Pool Allocation Tracker (records exact byte size of ngx_palloc_large)
 * ============================================================================ */

#define LARGE_REC_MAX 64
typedef struct {
    void  *pool;
    void  *alloc;
    size_t size;
} large_rec_t;

static __thread large_rec_t t_large_recs[LARGE_REC_MAX];
static __thread uint32_t    t_large_cnt = 0;

/* ============================================================================
 * Completed Request & Handshake Records
 * ============================================================================ */

#define MAX_REQ_RECS 512
#define MAX_HS_RECS  128

typedef struct {
    uint32_t req_id;
    uint32_t is_https;
    uint32_t conn_req_num;
    uint32_t epoll_events;
    uint64_t sent_bytes;

    /* Machine time (cycles @ 1.0 GHz) */
    uint64_t cpu_cyc;
    uint64_t wall_cyc;
    uint64_t recv_cyc;
    uint64_t cipher_cyc;
    uint32_t cipher_calls;
    uint32_t cipher_max_out;
    uint64_t cipher_bytes;

    /* Software-exact WSS (bytes & distinct 4 KiB pages) */
    uint32_t rpool_blocks;
    uint32_t rpool_large_cnt;
    uint64_t rpool_alloc_b;
    uint64_t rpool_used_b;
    uint64_t rpool_large_b;
    uint32_t arena_alloc_cnt;
    uint64_t arena_alloc_b;
    uint64_t arena_peak_b;
    uint32_t priv_4k_pages;
    uint32_t tls_4k_pages;

    /* Stack high-water mark (mode 1) */
    uint32_t stack_hwm_b;

    /* Hardware 4 KiB-page MMP PLB counters (mode 2 = Data, mode 3 = Code+Data) */
    uint64_t mmp_hit;
    uint64_t mmp_miss;
    uint64_t mmp_walk;
} req_rec_t;

typedef struct {
    uint32_t hs_id;
    uint32_t is_https;
    uint32_t hs_events;
    uint64_t hs_cpu_cyc;
    uint64_t hs_wall_cyc;
    uint32_t conn_alloc_cnt;
    uint64_t conn_alloc_b;
    uint64_t conn_live_b;
    uint64_t conn_peak_b;
    uint32_t conn_4k_pages;
    uint32_t stack_hwm_b;
} hs_rec_t;

static req_rec_t g_req_recs[MAX_REQ_RECS];
static uint32_t  g_req_cnt = 0;

static hs_rec_t  g_hs_recs[MAX_HS_RECS];
static uint32_t  g_hs_cnt = 0;

/* Active per-thread profiling state */
static __thread int      t_in_ev = 0;
static __thread uint64_t t_ev_enter_cyc = 0;

static __thread int      t_req_tentative = 0;
static __thread int      t_req_active = 0;
static __thread int      t_req_finished_this_ev = 0;
static __thread int      t_last_req_idx = -1;

static __thread uint64_t t_req_start_cyc = 0;
static __thread uint64_t t_req_slice_t0  = 0;
static __thread uint64_t t_req_cpu_cyc   = 0;
static __thread uint64_t t_req_recv_cyc  = 0;
static __thread uint32_t t_req_epoll_ev  = 0;
static __thread int      t_req_is_https  = 0;
static __thread uint64_t t_req_conn_num  = 0;

static __thread uint64_t t_req_cipher_cyc = 0;
static __thread uint32_t t_req_cipher_calls = 0;
static __thread uint64_t t_req_cipher_bytes = 0;
static __thread uint32_t t_req_cipher_max_out = 0;

static __thread uint32_t t_req_arena_cnt  = 0;
static __thread uint64_t t_req_arena_tot  = 0;
static __thread int64_t  t_req_arena_live = 0;
static __thread uint64_t t_req_arena_peak = 0;

static __thread uint32_t t_req_rpool_blocks = 0;
static __thread uint32_t t_req_rpool_large_cnt = 0;
static __thread uint64_t t_req_rpool_alloc_b = 0;
static __thread uint64_t t_req_rpool_used_b  = 0;
static __thread uint64_t t_req_rpool_large_b = 0;
static __thread uint64_t t_req_sent_bytes    = 0;
static __thread uint32_t t_req_stack_hwm     = 0;

static page_set_t t_priv_pset;
static page_set_t t_tls_pset;
static page_set_t t_conn_pset;

static __thread mmp_stats_t t_mmp_req_start;

/* Connection / Handshake tracking */
static __thread void    *t_conn_ptr = NULL;
static __thread int      t_conn_tracking = 0;
static __thread int      t_conn_is_https = 0;
static __thread int      t_hs_active = 0;
static __thread int      t_hs_finished_this_ev = 0;
static __thread int      t_last_hs_idx = -1;
static __thread uint64_t t_hs_wall_t0 = 0;
static __thread uint64_t t_hs_cpu_cyc = 0;
static __thread uint64_t t_hs_call_t0 = 0;
static __thread uint32_t t_hs_events  = 0;
static __thread uint32_t t_conn_alloc_cnt = 0;
static __thread uint64_t t_conn_alloc_b   = 0;
static __thread int64_t  t_conn_live_b    = 0;
static __thread uint64_t t_conn_peak_b    = 0;
static __thread uint32_t t_hs_stack_hwm   = 0;

/* ============================================================================
 * Arena Allocator Implementation
 * ============================================================================ */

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
    if (mem == MAP_FAILED) return NULL;
    ngx_mt_arena_t *a = (ngx_mt_arena_t *)mem;
    memset(a, 0, sizeof(*a));
    a->secret_canary = 0x5EC0000000000000ULL | (uint64_t)(worker_id + 1);
    a->worker_id = worker_id;
    a->use_lock  = use_lock;
    a->base = (uintptr_t)mem;
    a->size = size;
    a->bump = 4096;
    return a;
}

static int size_to_class(size_t sz) {
    size_t cap = (1ULL << ARENA_MIN_SHIFT);
    for (int c = 0; c < ARENA_NCLASSES; c++) {
        if (sz <= cap) return c;
        cap <<= 1;
    }
    return -1;
}

static inline void prof_note_alloc(void *ptr, size_t size) {
    if (!ptr || t_worker_id < 0) return;
    if (t_req_tentative || t_req_active) {
        t_req_arena_cnt++;
        t_req_arena_tot += (uint64_t)size;
        t_req_arena_live += (int64_t)size;
        if (t_req_arena_live > 0 && (uint64_t)t_req_arena_live > t_req_arena_peak) {
            t_req_arena_peak = (uint64_t)t_req_arena_live;
        }
        pset_add_range(&t_priv_pset, ptr, size);
    } else if (t_conn_tracking) {
        t_conn_alloc_cnt++;
        t_conn_alloc_b += (uint64_t)size;
        t_conn_live_b  += (int64_t)size;
        if (t_conn_live_b > 0 && (uint64_t)t_conn_live_b > t_conn_peak_b) {
            t_conn_peak_b = (uint64_t)t_conn_live_b;
        }
        pset_add_range(&t_conn_pset, ptr, size);
    }
}

static inline void prof_note_free(size_t size) {
    if (t_worker_id < 0) return;
    if (t_req_tentative || t_req_active) {
        t_req_arena_live -= (int64_t)size;
    } else if (t_conn_tracking) {
        t_conn_live_b -= (int64_t)size;
    }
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
    if (hdr) {
        hdr->req_size = (uint64_t)size;
        a->alloc_cnt++;
    }
    arena_unlock(a);

    if (!hdr) return NULL;
    void *res = (void *)(hdr + 1);
    prof_note_alloc(res, size);
    return res;
}

static void arena_free_ptr(ngx_mt_arena_t *a, void *ptr) {
    if (!ptr || !a) return;
    uintptr_t p = (uintptr_t)ptr;
    if (p < a->base + 4096 || p >= a->base + a->size) return;
    arena_blk_hdr_t *hdr = ((arena_blk_hdr_t *)ptr) - 1;
    if (hdr->magic != ARENA_MAGIC) return;

    size_t sz = (size_t)hdr->req_size;
    prof_note_free(sz);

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
                hdr->req_size = (uint64_t)size;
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
                    hdr->req_size = (uint64_t)size;
                    a->bump = end_off;
                    a->alloc_cnt++;
                    res = (void *)(a->base + payload_off);
                }
            }
            arena_unlock(a);
            if (res) {
                prof_note_alloc(res, size);
                return res;
            }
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
                if (size <= old_cap) {
                    if (size > hdr->req_size) {
                        prof_note_alloc((uint8_t *)ptr + hdr->req_size, size - (size_t)hdr->req_size);
                    }
                    hdr->req_size = (uint64_t)size;
                    return ptr;
                }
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
 * Pure 4 KiB-Page Uniform-L3 MMP Helper (NO 2 MiB shortcut, NO 128 B leaf!)
 * ============================================================================ */

static int mmp_set_perm_4k_only(mmp_domain_t *dom, const void *addr, size_t len, uint64_t perm) {
    if (len == 0) return 0;
    uint64_t cur = ((uint64_t)(uintptr_t)addr) & ~4095ULL;
    uint64_t end = (((uint64_t)(uintptr_t)addr) + (uint64_t)len + 4095ULL) & ~4095ULL;
    while (cur < end) {
        uint64_t i0 = (cur >> 39) & 0x1FFULL;
        uint64_t i1 = (cur >> 30) & 0x1FFULL;
        uint64_t i2 = (cur >> 21) & 0x1FFULL;
        uint64_t i3 = (cur >> 12) & 0x1FFULL;
        uint64_t *l1 = mmp_ensure_table(dom->pool, &dom->l0_va[i0]);
        if (!l1) return -1;
        uint64_t *l2 = mmp_ensure_table(dom->pool, &l1[i1]);
        if (!l2) return -1;
        uint64_t *l3 = mmp_ensure_table(dom->pool, &l2[i2]);
        if (!l3) return -1;
        l3[i3] = mmp_entry_uniform(perm);
        cur += 4096ULL;
    }
    __asm__ __volatile__("fence rw, rw" ::: "memory");
    return 0;
}

/* ============================================================================
 * Exact Stack High-Water Mark Sentinel (Mode 1 ONLY, 32 KiB window below sp)
 * ============================================================================ */

#define STACK_SENTINEL_BYTES 32768U
#define STACK_SENTINEL_GUARD 256U
#define STACK_SENTINEL_PAT   0xA55AA55AA55AA55AULL

static __thread uintptr_t t_stk_base = 0;
static __thread uintptr_t t_stk_top  = 0;

static __attribute__((noinline)) void stack_sentinel_paint(void) {
    uintptr_t cur_sp = 0;
    __asm__ __volatile__("mv %0, sp" : "=r"(cur_sp));
    uintptr_t s_lo = (uintptr_t)g_worker_stacks[0] + 4096ULL;
    uintptr_t top  = (cur_sp - STACK_SENTINEL_GUARD) & ~7ULL;
    uintptr_t lo   = (top > s_lo + STACK_SENTINEL_BYTES) ? (top - STACK_SENTINEL_BYTES) : s_lo;
    if (lo >= top) { t_stk_base = t_stk_top = 0; return; }
    t_stk_base = lo;
    t_stk_top  = top;
    volatile uint64_t *p = (volatile uint64_t *)lo;
    size_t n = (size_t)((top - lo) / 8ULL);
    for (size_t i = 0; i < n; i++) {
        p[i] = STACK_SENTINEL_PAT;
    }
}

static __attribute__((noinline)) uint32_t stack_sentinel_scan(void) {
    if (t_stk_base == 0 || t_stk_top <= t_stk_base) return 0;
    volatile uint64_t *p = (volatile uint64_t *)t_stk_base;
    size_t n = (size_t)((t_stk_top - t_stk_base) / 8ULL);
    size_t first = n;
    for (size_t i = 0; i < n; i++) {
        if (p[i] != STACK_SENTINEL_PAT) {
            first = i;
            break;
        }
    }
    return (uint32_t)((n - first) * 8ULL) + STACK_SENTINEL_GUARD;
}

/* ============================================================================
 * Dump Complete Profiling Log to /tmp/nginx_req_prof.log
 * ============================================================================ */

static void dump_prof_log(void) {
    int fd = open("/tmp/nginx_req_prof.log", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return;

    char hdr[512];
    int hn = snprintf(hdr, sizeof(hdr),
        "META prof_mode=%d elf_rx_len=%lu elf_rw_len=%lu reqs=%u handshakes=%u\n",
        g_prof_mode, (unsigned long)g_elf_rx_len, (unsigned long)g_elf_rw_len,
        g_req_cnt, g_hs_cnt);
    if (hn > 0) (void)write(fd, hdr, (size_t)hn);

    for (uint32_t i = 0; i < g_hs_cnt; i++) {
        const hs_rec_t *h = &g_hs_recs[i];
        char line[384];
        int n = snprintf(line, sizeof(line),
            "HS id=%u https=%u ev=%u cpu=%llu wall=%llu "
            "alloc_cnt=%u alloc_b=%llu live_b=%llu peak_b=%llu pages=%u stack_hwm=%u\n",
            h->hs_id, h->is_https, h->hs_events,
            (unsigned long long)h->hs_cpu_cyc, (unsigned long long)h->hs_wall_cyc,
            h->conn_alloc_cnt, (unsigned long long)h->conn_alloc_b,
            (unsigned long long)h->conn_live_b, (unsigned long long)h->conn_peak_b,
            h->conn_4k_pages, h->stack_hwm_b);
        if (n > 0) (void)write(fd, line, (size_t)n);
    }

    for (uint32_t i = 0; i < g_req_cnt; i++) {
        const req_rec_t *r = &g_req_recs[i];
        char line[512];
        int n = snprintf(line, sizeof(line),
            "REQ id=%u https=%u creq=%u sent=%llu ev=%u "
            "cpu=%llu wall=%llu recv=%llu cipher=%llu ccalls=%u cbytes=%llu cmax=%u "
            "rblk=%u ralloc=%llu rused=%llu lcnt=%u lbytes=%llu "
            "acnt=%u abytes=%llu apeak=%llu ppages=%u tpages=%u stack=%u "
            "mhit=%llu mmiss=%llu mwalk=%llu\n",
            r->req_id, r->is_https, r->conn_req_num, (unsigned long long)r->sent_bytes,
            r->epoll_events,
            (unsigned long long)r->cpu_cyc, (unsigned long long)r->wall_cyc,
            (unsigned long long)r->recv_cyc, (unsigned long long)r->cipher_cyc,
            r->cipher_calls, (unsigned long long)r->cipher_bytes, r->cipher_max_out,
            r->rpool_blocks, (unsigned long long)r->rpool_alloc_b,
            (unsigned long long)r->rpool_used_b, r->rpool_large_cnt,
            (unsigned long long)r->rpool_large_b,
            r->arena_alloc_cnt, (unsigned long long)r->arena_alloc_b,
            (unsigned long long)r->arena_peak_b, r->priv_4k_pages, r->tls_4k_pages,
            r->stack_hwm_b,
            (unsigned long long)r->mmp_hit, (unsigned long long)r->mmp_miss,
            (unsigned long long)r->mmp_walk);
        if (n > 0) (void)write(fd, line, (size_t)n);
    }

    close(fd);
}

/* ============================================================================
 * Request / Event / Handshake Profiling Hooks
 * ============================================================================ */

void ngx_req_prof_ev_enter(void) {
    if (t_worker_id < 0) return;
    t_req_finished_this_ev = 0;
    t_hs_finished_this_ev = 0;
    if (g_prof_mode == 1) {
        stack_sentinel_paint();
    }
    uint64_t now = prof_rdcycle();
    t_ev_enter_cyc = now;
    t_in_ev = 1;
    if (t_req_active) {
        t_req_slice_t0 = now;
    }
}

void ngx_req_prof_ev_exit(void) {
    if (t_worker_id < 0 || !t_in_ev) return;
    uint64_t now = prof_rdcycle();
    t_in_ev = 0;
    if (t_req_active) {
        t_req_cpu_cyc += (now - t_req_slice_t0);
        t_req_epoll_ev++;
    }
    if (g_prof_mode == 1) {
        uint32_t depth = stack_sentinel_scan();
        if (t_req_active) {
            if (depth > t_req_stack_hwm) t_req_stack_hwm = depth;
        } else if (t_req_finished_this_ev && t_last_req_idx >= 0) {
            if (depth > g_req_recs[t_last_req_idx].stack_hwm_b) {
                g_req_recs[t_last_req_idx].stack_hwm_b = depth;
            }
        }
        if (t_hs_active) {
            if (depth > t_hs_stack_hwm) t_hs_stack_hwm = depth;
        } else if (t_hs_finished_this_ev && t_last_hs_idx >= 0) {
            if (depth > g_hs_recs[t_last_hs_idx].stack_hwm_b) {
                g_hs_recs[t_last_hs_idx].stack_hwm_b = depth;
            }
        }
    }
    if (t_req_finished_this_ev || t_hs_finished_this_ev) {
        dump_prof_log();
    }
}

void ngx_req_prof_recv_begin(int is_https) {
    if (t_worker_id < 0 || t_req_active) return;
    t_req_tentative = 1;
    t_req_is_https = is_https;
    t_req_cpu_cyc = 0;
    t_req_recv_cyc = 0;
    t_req_epoll_ev = 0;
    t_req_cipher_cyc = 0;
    t_req_cipher_calls = 0;
    t_req_cipher_bytes = 0;
    t_req_cipher_max_out = 0;
    t_req_arena_cnt = 0;
    t_req_arena_tot = 0;
    t_req_arena_live = 0;
    t_req_arena_peak = 0;
    t_req_rpool_blocks = 0;
    t_req_rpool_large_cnt = 0;
    t_req_rpool_alloc_b = 0;
    t_req_rpool_used_b = 0;
    t_req_rpool_large_b = 0;
    t_req_sent_bytes = 0;
    t_req_stack_hwm = 0;
    t_large_cnt = 0;
    pset_reset(&t_priv_pset);
    pset_reset(&t_tls_pset);

    if ((g_prof_mode == 2 || g_prof_mode == 3) && g_mmp_ready) {
        mmp_flush_all();
        mmp_read_stats_fast(&t_mmp_req_start);
    }
    uint64_t now = prof_rdcycle();
    t_req_start_cyc = now;
    t_req_slice_t0  = now;
}

void ngx_req_prof_recv_end(ssize_t n) {
    if (t_worker_id < 0 || !t_req_tentative) return;
    t_req_tentative = 0;
    if (n > 0) {
        uint64_t now = prof_rdcycle();
        t_req_recv_cyc = now - t_req_start_cyc;
        t_req_active = 1;
    }
}

void ngx_req_prof_req_created(void *c_ptr, void *r_ptr, int is_https, uint64_t conn_req_num) {
    (void)c_ptr;
    (void)r_ptr;
    if (t_worker_id < 0) return;
    if (!t_req_active) {
        /* Fallback for pipelined request */
        ngx_req_prof_recv_begin(is_https);
        t_req_tentative = 0;
        t_req_active = 1;
    }
    t_req_is_https = is_https;
    t_req_conn_num = conn_req_num;

    /* For plain HTTP connections, finalize connection WSS on request #1 */
    if (!is_https && t_conn_tracking && conn_req_num == 1) {
        t_conn_tracking = 0;
        if (g_hs_cnt < MAX_HS_RECS) {
            hs_rec_t *h = &g_hs_recs[g_hs_cnt];
            h->hs_id = g_hs_cnt + 1;
            h->is_https = 0;
            h->hs_events = 0;
            h->hs_cpu_cyc = 0;
            h->hs_wall_cyc = 0;
            h->conn_alloc_cnt = t_conn_alloc_cnt;
            h->conn_alloc_b = t_conn_alloc_b;
            h->conn_live_b = (t_conn_live_b > 0) ? (uint64_t)t_conn_live_b : 0ULL;
            h->conn_peak_b = t_conn_peak_b;
            h->conn_4k_pages = t_conn_pset.cnt;
            h->stack_hwm_b = 0;
            g_hs_cnt++;
        }
    }
}

void ngx_req_prof_palloc_large(void *pool_ptr, void *alloc_ptr, size_t size) {
    if (t_worker_id < 0 || !alloc_ptr) return;
    if (t_req_active || t_req_tentative) {
        if (t_large_cnt < LARGE_REC_MAX) {
            t_large_recs[t_large_cnt].pool  = pool_ptr;
            t_large_recs[t_large_cnt].alloc = alloc_ptr;
            t_large_recs[t_large_cnt].size  = size;
            t_large_cnt++;
        }
        pset_add_range(&t_priv_pset, alloc_ptr, size);
    }
}

void ngx_req_prof_req_free_begin(void *r_ptr, void *pool_ptr,
                                 const void *cbuf_start, size_t cbuf_len,
                                 uint64_t sent_bytes) {
    (void)r_ptr;
    if (t_worker_id < 0 || !t_req_active) return;
    t_req_sent_bytes = sent_bytes;

    if (cbuf_start && cbuf_len > 0) {
        pset_add_range(&t_priv_pset, cbuf_start, cbuf_len);
    }

    ngx_pool_t *pool = (ngx_pool_t *)pool_ptr;
    uint32_t nblk = 0;
    uint64_t alloc_b = 0;
    uint64_t used_b  = 0;
    for (ngx_pool_t *p = pool; p != NULL; p = p->d.next) {
        size_t b_alloc = (size_t)(p->d.end  - (u_char *)p);
        size_t b_used  = (size_t)(p->d.last - (u_char *)p);
        nblk++;
        alloc_b += (uint64_t)b_alloc;
        used_b  += (uint64_t)b_used;
        pset_add_range(&t_priv_pset, p, b_alloc);
    }

    uint32_t lcnt = 0;
    uint64_t lbytes = 0;
    for (uint32_t i = 0; i < t_large_cnt; i++) {
        if (t_large_recs[i].pool == pool_ptr) {
            lcnt++;
            lbytes += (uint64_t)t_large_recs[i].size;
        }
    }
    t_req_rpool_blocks    = nblk;
    t_req_rpool_large_cnt = lcnt;
    t_req_rpool_large_b   = lbytes;
    t_req_rpool_alloc_b   = alloc_b + lbytes;
    t_req_rpool_used_b    = used_b + lbytes;
}

void ngx_req_prof_req_free_end(void) {
    if (t_worker_id < 0 || !t_req_active) return;

    uint64_t now = prof_rdcycle();
    t_req_cpu_cyc += (now - t_req_slice_t0);
    uint64_t wall_cyc = now - t_req_start_cyc;
    t_req_epoll_ev++;

    uint64_t mhit = 0, mmiss = 0, mwalk = 0;
    if ((g_prof_mode == 2 || g_prof_mode == 3) && g_mmp_ready) {
        mmp_stats_t st_end;
        mmp_read_stats_fast(&st_end);
        mhit  = st_end.hit - t_mmp_req_start.hit;
        mmiss = st_end.miss - t_mmp_req_start.miss;
        mwalk = st_end.walk_loads - t_mmp_req_start.walk_loads;
    }

    t_req_active = 0;
    t_req_finished_this_ev = 1;

    if (g_req_cnt < MAX_REQ_RECS) {
        int idx = (int)g_req_cnt;
        req_rec_t *rec = &g_req_recs[idx];
        rec->req_id          = g_req_cnt + 1;
        rec->is_https        = (uint32_t)t_req_is_https;
        rec->conn_req_num    = (uint32_t)t_req_conn_num;
        rec->epoll_events    = t_req_epoll_ev;
        rec->sent_bytes      = t_req_sent_bytes;
        rec->cpu_cyc         = t_req_cpu_cyc;
        rec->wall_cyc        = wall_cyc;
        rec->recv_cyc        = t_req_recv_cyc;
        rec->cipher_cyc      = t_req_cipher_cyc;
        rec->cipher_calls    = t_req_cipher_calls;
        rec->cipher_max_out  = t_req_cipher_max_out;
        rec->cipher_bytes    = t_req_cipher_bytes;
        rec->rpool_blocks    = t_req_rpool_blocks;
        rec->rpool_large_cnt = t_req_rpool_large_cnt;
        rec->rpool_alloc_b   = t_req_rpool_alloc_b;
        rec->rpool_used_b    = t_req_rpool_used_b;
        rec->rpool_large_b   = t_req_rpool_large_b;
        rec->arena_alloc_cnt = t_req_arena_cnt;
        rec->arena_alloc_b   = t_req_arena_tot;
        rec->arena_peak_b    = t_req_arena_peak;
        rec->priv_4k_pages   = t_priv_pset.cnt;
        rec->tls_4k_pages    = t_tls_pset.cnt;
        rec->stack_hwm_b     = t_req_stack_hwm;
        rec->mmp_hit         = mhit;
        rec->mmp_miss        = mmiss;
        rec->mmp_walk        = mwalk;
        g_req_cnt++;
        t_last_req_idx = idx;
    }
}

void ngx_req_prof_conn_init(void *c_ptr, int is_https) {
    if (t_worker_id < 0) return;
    t_conn_ptr       = c_ptr;
    t_conn_tracking  = 1;
    t_conn_is_https  = is_https;
    t_hs_active      = 0;
    t_hs_cpu_cyc     = 0;
    t_hs_wall_t0     = 0;
    t_hs_events      = 0;
    t_conn_alloc_cnt = 0;
    t_conn_alloc_b   = 0;
    t_conn_live_b    = 0;
    t_conn_peak_b    = 0;
    t_hs_stack_hwm   = 0;
    pset_reset(&t_conn_pset);
}

void ngx_req_prof_hs_enter(void *c_ptr) {
    if (t_worker_id < 0) return;
    if (c_ptr != t_conn_ptr) {
        ngx_req_prof_conn_init(c_ptr, 1);
    }
    uint64_t now = prof_rdcycle();
    if (!t_hs_active) {
        t_hs_active = 1;
        t_hs_wall_t0 = now;
    }
    t_hs_call_t0 = now;
}

void ngx_req_prof_hs_exit(void *c_ptr, int completed) {
    (void)c_ptr;
    if (t_worker_id < 0 || !t_hs_active) return;
    uint64_t now = prof_rdcycle();
    t_hs_cpu_cyc += (now - t_hs_call_t0);
    t_hs_events++;
    if (completed) {
        t_hs_active = 0;
        t_conn_tracking = 0;
        t_hs_finished_this_ev = 1;
        if (g_hs_cnt < MAX_HS_RECS) {
            int idx = (int)g_hs_cnt;
            hs_rec_t *h = &g_hs_recs[idx];
            h->hs_id          = g_hs_cnt + 1;
            h->is_https       = 1;
            h->hs_events      = t_hs_events;
            h->hs_cpu_cyc     = t_hs_cpu_cyc;
            h->hs_wall_cyc    = now - t_hs_wall_t0;
            h->conn_alloc_cnt = t_conn_alloc_cnt;
            h->conn_alloc_b   = t_conn_alloc_b;
            h->conn_live_b    = (t_conn_live_b > 0) ? (uint64_t)t_conn_live_b : 0ULL;
            h->conn_peak_b    = t_conn_peak_b;
            h->conn_4k_pages  = t_conn_pset.cnt;
            h->stack_hwm_b    = t_hs_stack_hwm;
            g_hs_cnt++;
            t_last_hs_idx = idx;
        }
    }
}

/* Called from OpenSSL aes_gcm_tls_cipher (e_aes_mt_iso.c) */
int ngx_mt_run_isolated_request(ngx_mt_cipher_fn_t fn,
                                void *ctx, size_t ctx_sz,
                                void *gctx, size_t gctx_sz,
                                void *iv, size_t iv_len,
                                unsigned char *out,
                                const unsigned char *in,
                                size_t len)
{
    uint64_t t0 = prof_rdcycle();
    int rv = fn(ctx, out, in, len);
    uint64_t dt = prof_rdcycle() - t0;

    if (t_worker_id >= 0 && (t_req_tentative || t_req_active)) {
        t_req_cipher_cyc   += dt;
        t_req_cipher_calls += 1U;
        t_req_cipher_bytes += (uint64_t)len;
        if ((uint32_t)len > t_req_cipher_max_out) {
            t_req_cipher_max_out = (uint32_t)len;
        }
        pset_add_range(&t_tls_pset, ctx, ctx_sz);
        pset_add_range(&t_tls_pset, gctx, gctx_sz);
        if (iv && iv_len) pset_add_range(&t_tls_pset, iv, iv_len);
        if (out && len)   pset_add_range(&t_tls_pset, out, len);
    }
    return rv;
}

/* ============================================================================
 * Master Init, ELF Discovery & Worker Thread Setup
 * ============================================================================ */

extern char __executable_start[];
extern char _edata[];
extern char _end[];
extern char **environ;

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
    g_code_base = (uintptr_t)__executable_start & ~4095ULL;
    g_code_len  = (((uintptr_t)_edata - g_code_base) + 4095ULL) & ~4095ULL;
    if (g_elf_rx_len == 0) { g_elf_rx_base = g_code_base; g_elf_rx_len = g_code_len; }
    if (g_elf_rw_len == 0) {
        g_elf_rw_base = g_code_base;
        g_elf_rw_len  = (((uintptr_t)_end - g_code_base) + 4095ULL) & ~4095ULL;
    }
}

static int read_int_env_or_file(const char *env_name, const char *path, int def_val) {
    const char *e = getenv(env_name);
    if (e && e[0] >= '0' && e[0] <= '9') return atoi(e);
    int fd = open(path, O_RDONLY);
    if (fd >= 0) {
        char buf[16];
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n > 0) {
            buf[n] = '\0';
            if (buf[0] >= '0' && buf[0] <= '9') return atoi(buf);
        }
    }
    return def_val;
}

static void relocate_environ_to_shared_arena(void) {
    if (!environ || !g_master_shared_arena) return;
    size_t n = 0;
    while (environ[n] != NULL) n++;
    char **new_env = (char **)ngx_mt_arena_alloc((n + 1) * sizeof(char *));
    if (!new_env) return;
    for (size_t i = 0; i < n; i++) {
        size_t len = strlen(environ[i]) + 1;
        char *s = (char *)ngx_mt_arena_alloc(len);
        if (s) { memcpy(s, environ[i], len); new_env[i] = s; }
        else { new_env[i] = environ[i]; }
    }
    new_env[n] = NULL;
    environ = new_env;
}

void ngx_mt_init_master(void) {
    g_prof_mode = read_int_env_or_file("REQ_PROF_MODE", "/tmp/req_prof_mode", 0);
    ngx_mt_mode = NGX_MT_MODE_PTHREAD;
    ngx_mt_sectest = 0;

    discover_elf_segments();
    g_brk_base = (uintptr_t)prof_sys_brk(0) & ~4095ULL;

    /* Enable scounteren in U-mode without turning on MMP yet */
    (void)mmp_set_ctl(0);
    g_rdcycle_ok = 1;

    if (g_prof_mode == 2 || g_prof_mode == 3) {
        if (mmp_pool_init(&g_mmp_pool, 1024 * 1024) == 0) {
            g_mmp_ready = 1;
        }
        mmp_reset_stats();
    }

    g_master_shared_arena = arena_create(NGX_MT_MASTER_ARENA_SZ, -1, 1);
    t_cur_arena = g_master_shared_arena;
    t_worker_id = -1;
    relocate_environ_to_shared_arena();

    CRYPTO_set_mem_functions(ossl_arena_malloc, ossl_arena_realloc, ossl_arena_free);
}

void ngx_mt_register_shm(void *addr, size_t size) {
    if (addr && size > 0 && g_shm_base == 0) {
        g_shm_base = (uintptr_t)addr;
        g_shm_len  = (size + 4095ULL) & ~4095ULL;
    }
}

void ngx_mt_begin_spawn_timer(int n_workers) { ngx_mt_num_workers = n_workers; }
void ngx_mt_fork_worker_ready(void) {}
void ngx_mt_wait_fork_workers_ready(int n_workers) { (void)n_workers; }

typedef struct {
    ngx_cycle_t          *master_cycle;
    int                   worker_id;
    ngx_mt_worker_loop_pt loop_fn;
} worker_start_arg_t;

static worker_start_arg_t g_worker_args[NGX_MT_MAX_WORKERS];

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
        for (size_t k = 0; k < nls; k++) ls_copy[k].connection = NULL;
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

static void worker_install_4k_mmp(int wid) {
    if (!g_mmp_ready) return;
    uintptr_t tp_val = 0;
    __asm__ __volatile__("mv %0, tp" : "=r"(tp_val));

    (void)mmp_domain_init(&g_mmp_4k_dom, &g_mmp_pool, 10, MMP_PERM_NONE);
    (void)mmp_set_perm_4k_only(&g_mmp_4k_dom, (const void *)g_code_base, (size_t)g_code_len, MMP_PERM_RWX);
    (void)mmp_set_perm_4k_only(&g_mmp_4k_dom, (const void *)g_elf_rw_base, (size_t)g_elf_rw_len, MMP_PERM_RW);
    if (g_master_shared_arena) {
        (void)mmp_set_perm_4k_only(&g_mmp_4k_dom, (const void *)g_master_shared_arena->base,
                                   g_master_shared_arena->size, MMP_PERM_RW);
    }
    (void)mmp_set_perm_4k_only(&g_mmp_4k_dom, g_worker_stacks[wid], NGX_MT_STACK_SIZE, MMP_PERM_RW);
    (void)mmp_set_perm_4k_only(&g_mmp_4k_dom, (const void *)g_worker_arenas[wid]->base,
                               g_worker_arenas[wid]->size, MMP_PERM_RW);
    (void)mmp_set_perm_4k_only(&g_mmp_4k_dom, g_mmp_pool.base_va, g_mmp_pool.size, MMP_PERM_RW);
    if (g_shm_base && g_shm_len) {
        (void)mmp_set_perm_4k_only(&g_mmp_4k_dom, (const void *)g_shm_base, g_shm_len, MMP_PERM_RW);
    }
    if (g_brk_end > g_brk_base) {
        (void)mmp_set_perm_4k_only(&g_mmp_4k_dom, (const void *)g_brk_base,
                                   (size_t)(g_brk_end - g_brk_base), MMP_PERM_RW);
    }
    /* Map generous TLS window around tp (covers TCB + all __thread vars) */
    uintptr_t tls_lo = (tp_val - 4096ULL) & ~4095ULL;
    (void)mmp_set_perm_4k_only(&g_mmp_4k_dom, (const void *)tls_lo, 32768, MMP_PERM_RW);

    (void)mmp_set_ctl(MMP_CTL_USER_CFG);
    mmp_flush_all();
    mmp_switch(&g_mmp_4k_dom);
    uint64_t ctl = MMP_CTL_EN | MMP_CTL_USER_CFG;
    if (g_prof_mode == 3) ctl |= MMP_CTL_EXEC_EN;
    (void)mmp_set_ctl(ctl);
}

static void *worker_thread_trampoline(void *raw) {
    worker_start_arg_t *arg = (worker_start_arg_t *)raw;
    int wid = arg->worker_id;

    /* Pin Worker 0 to CPU 0 so per-hart MMP CSRs/PLB and rdcycle stay consistent */
    if (wid == 0) {
        mmp_pin_cpu0();
    }

    t_worker_id = wid;
    t_cur_arena = g_worker_arenas[wid];

    ngx_process = NGX_PROCESS_WORKER;
    ngx_worker  = (ngx_uint_t)wid;
    ngx_pid     = (ngx_pid_t)(getpid() * 100 + wid + 1);
    ngx_exiting = 0;

    ngx_cycle_t *wcycle = clone_worker_cycle(arg->master_cycle);
    if (!wcycle) return NULL;
    ngx_cycle = wcycle;

    for (ngx_uint_t i = 0; wcycle->modules[i]; i++) {
        if (wcycle->modules[i]->init_process) {
            if (wcycle->modules[i]->init_process(wcycle) == NGX_ERROR) return NULL;
        }
    }

    while (!g_mt_all_workers_launched) {
        sched_yield();
    }

    if ((g_prof_mode == 2 || g_prof_mode == 3) && wid == 0) {
        worker_install_4k_mmp(wid);
    }

    __sync_fetch_and_add(&g_mt_workers_ready, 1);
    arg->loop_fn(wcycle, wid);

    if (g_prof_mode == 2 || g_prof_mode == 3) {
        (void)mmp_set_ctl(0);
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
    g_mt_all_workers_launched = 0;
    g_brk_end = ((uintptr_t)prof_sys_brk(0) + 65535ULL) & ~4095ULL;

    for (int i = 0; i < n_workers; i++) {
        g_worker_reqs[i] = 0;
        g_worker_arenas[i] = arena_create(NGX_MT_ARENA_SIZE, i, 0);
        g_worker_stacks[i] = mmap(NULL, NGX_MT_STACK_SIZE, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (!g_worker_arenas[i] || g_worker_stacks[i] == MAP_FAILED) return -1;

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
        pthread_attr_destroy(&attr);
    }

    g_mt_all_workers_launched = 1;
    while (g_mt_workers_ready < n_workers) {
        sched_yield();
    }
    dump_prof_log();
    return 0;
}

void ngx_mt_note_request(void) {
    if (t_worker_id >= 0 && t_worker_id < NGX_MT_MAX_WORKERS) {
        __sync_add_and_fetch(&g_worker_reqs[t_worker_id], 1ULL);
    }
}

void ngx_mt_dump_stats(void) {
    dump_prof_log();
}

void ngx_mt_stop_worker_threads(void) {
    ngx_terminate = 1;
    dump_prof_log();
    _exit(0);
}
