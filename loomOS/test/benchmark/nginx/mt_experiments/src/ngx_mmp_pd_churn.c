/*
 * Nginx MMP PD-ID Consumption & Wrap-Around Overhead Benchmark (ngx_mmp_pd_churn.c)
 *
 * Evaluates MMP's PD-ID exhaustion, global PLB flush (mmp_flush_all), victim PLB
 * pollution/refill, and 4-core SMP cross-core PLB shootdown overhead inside live
 * HTTPS Nginx on AstroposMMP (VCU118 @ 1.0 GHz).
 *
 * Configured via /tmp/mmp_churn_cfg (key=val lines):
 *   mode=0 : Persistent Worker PD + Reusable Request PD (Baseline, 0 PD churn)
 *   mode=1 : Per-request short-lived PD create/destroy inside Nginx HTTPS
 *            (churn_n short-lived PDs per cipher call, wrapping at pdid_max)
 *            build_tbl=0 -> template table (isolates pure PD-ID + PLB miss + wrap flush)
 *            build_tbl=1 -> full fresh 4-level table build + PD-ID + PLB miss + wrap flush
 *            smp_flush=0 -> local mmp_flush_all() on wrap
 *            smp_flush=1 -> real 4-core SMP cross-core mmp_flush_all() barrier on wrap
 *   mode=2 : Co-running rapid PD churner on CPU 1..3 exhausting global PD-IDs [1..pdid_max-1]
 *            while Victim Nginx Worker 0 (CPU 0) serves HTTPS requests with warm PD
 *   mode=3 : Controlled in-worker PD-ID wrap-around sweep (pdid_max = 16..65536)
 *            interleaved with real AES-GCM TLS cipher work, 1-core vs 4-core SMP shootdown
 *            (runs on startup, writes /tmp/nginx_mmp_pd_sweep.txt, and exits)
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

static inline uint64_t ch_rdcycle(void) {
    uint64_t c;
    __asm__ __volatile__("rdcycle %0" : "=r"(c));
    return c;
}

static inline uint64_t ch_sys_brk(uint64_t addr) {
    register uint64_t a0 __asm__("a0") = addr;
    register uint64_t a7 __asm__("a7") = 214;
    __asm__ __volatile__("ecall" : "+r"(a0) : "r"(a7) : "memory");
    return a0;
}

static inline void ch_pin_cpu(int cpu) {
    uint64_t mask = (1ULL << (unsigned)cpu);
    register long a0 __asm__("a0") = 0;
    register long a1 __asm__("a1") = (long)sizeof(mask);
    register long a2 __asm__("a2") = (long)(uintptr_t)&mask;
    register long a7 __asm__("a7") = __NR_sched_setaffinity;
    __asm__ __volatile__("ecall" : "+r"(a0) : "r"(a1), "r"(a2), "r"(a7) : "memory");
    for (int i = 0; i < 4; i++) {
        register long y0 __asm__("a0") = 0;
        register long y7 __asm__("a7") = __NR_sched_yield;
        __asm__ __volatile__("ecall" : "+r"(y0) : "r"(y7) : "memory");
    }
}

/* ============================================================================
 * Arena Allocator (same lock-free per-worker arena)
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

int ngx_mt_mode = NGX_MT_MODE_PTHREAD;
int ngx_mt_sectest = 0;
int ngx_mt_num_workers = 0;

/* Configuration */
static int      g_cfg_mode      = 0;
static uint32_t g_cfg_pdid_max  = 256;   /* Hardware PD-ID wrap capacity */
static uint32_t g_cfg_churn_n   = 1;     /* Short-lived PDs per cipher call (mode 1) */
static int      g_cfg_build_tbl = 0;     /* 0=template table, 1=full table build */
static int      g_cfg_smp_flush = 0;     /* 0=local flush, 1=4-core SMP shootdown */
static uint32_t g_cfg_churn_delay = 0;   /* Optional spin cycles per churn iter (mode 2) */

/* Memory bounds */
static uintptr_t g_elf_rx_base = 0, g_elf_rx_len = 0;
static uintptr_t g_elf_rw_base = 0, g_elf_rw_len = 0;
static uintptr_t g_code_base   = 0, g_code_len   = 0;
static uintptr_t g_brk_base    = 0, g_brk_end    = 0;
static uintptr_t g_shm_base    = 0;
static size_t    g_shm_len     = 0;

static volatile int g_mt_workers_ready = 0;
static volatile int g_mt_all_workers_launched = 0;

/* MMP Domains & Pools */
static mmp_pool_t   g_mmp_pool;
static mmp_domain_t g_worker_dom;
static mmp_domain_t g_req_dom;
static mmp_domain_t g_tmpl_dom;     /* Template short-lived thread domain (128B L4 for objects) */
static size_t       g_scratch_off = 0;
static uint64_t    *g_tmpl_objs[4]; /* 4 distinct 4KiB pages for short-lived thread WSS */

/* Global PD-ID Allocator & 4-Core SMP Shootdown State */
static volatile uint64_t g_next_pdid      = 32;
static volatile uint64_t g_wrap_epoch     = 0;
static volatile int      g_smp_stop       = 0;
static volatile int      g_smp_ready      = 0;
static int               g_num_helpers    = 0;
static pthread_t         g_helper_tids[1];
static void             *g_shootdown_pg   = NULL;
static volatile int      g_shootdown_prot = 0;
static volatile uint64_t g_churn_total_pds   = 0;
static volatile uint64_t g_churn_total_wraps = 0;
static volatile uint64_t g_churn_start_cyc   = 0;
static volatile uint64_t g_churn_last_cyc    = 0;

/* Per-request & cumulative metrics */
static volatile uint64_t g_tot_reqs        = 0;
static volatile uint64_t g_tot_req_cpu     = 0;
static volatile uint64_t g_tot_req_wall    = 0;
static volatile uint64_t g_tot_calls       = 0;
static volatile uint64_t g_tot_bytes       = 0;
static volatile uint64_t g_tot_setup_cyc   = 0;
static volatile uint64_t g_tot_churn_cyc   = 0;
static volatile uint64_t g_tot_wrap_cyc    = 0;
static volatile uint64_t g_tot_cipher_cyc  = 0;
static volatile uint64_t g_tot_td_cyc      = 0;
static volatile uint64_t g_tot_pds         = 0;
static volatile uint64_t g_tot_wraps       = 0;
static volatile uint64_t g_tot_victim_flushes = 0;
static volatile uint64_t g_tot_tbl_bytes   = 0;

/* Active request timing state on Worker 0 */
static __thread int      t_in_ev = 0;
static __thread int      t_req_tentative = 0;
static __thread int      t_req_active = 0;
static __thread int      t_req_finished = 0;
static __thread uint64_t t_req_start_cyc = 0;
static __thread uint64_t t_req_slice_t0  = 0;
static __thread uint64_t t_req_cpu_cyc   = 0;
static __thread uint64_t t_local_epoch   = 0;

static __thread uintptr_t t_prev_ctx = 0, t_prev_gctx = 0, t_prev_out = 0, t_prev_iv = 0;
static __thread size_t    t_prev_out_len = 0, t_prev_iv_len = 0;

/* ============================================================================
 * Arena Functions
 * ============================================================================ */

static void arena_lock(ngx_mt_arena_t *a) {
    if (!a->use_lock) return;
    while (__sync_lock_test_and_set(&a->lock, 1)) __asm__ __volatile__("" ::: "memory");
}
static void arena_unlock(ngx_mt_arena_t *a) {
    if (!a->use_lock) return;
    __sync_lock_release(&a->lock);
}
static ngx_mt_arena_t *arena_create(size_t size, int worker_id, int use_lock) {
    void *mem = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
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
        size_t cap = (cls >= 0) ? (1ULL << (ARENA_MIN_SHIFT + cls)) : ((need + 4095ULL) & ~4095ULL);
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
    if (hdr) { hdr->req_size = (uint64_t)size; a->alloc_cnt++; }
    arena_unlock(a);
    return hdr ? (void *)(hdr + 1) : NULL;
}
static void arena_free_ptr(ngx_mt_arena_t *a, void *ptr) {
    if (!ptr || !a) return;
    uintptr_t p = (uintptr_t)ptr;
    if (p < a->base + 4096 || p >= a->base + a->size) return;
    arena_blk_hdr_t *hdr = ((arena_blk_hdr_t *)ptr) - 1;
    if (hdr->magic != ARENA_MAGIC) return;
    arena_lock(a);
    if ((hdr->cls & 0x80000000U) == 0 && hdr->cls < ARENA_NCLASSES) {
        if (hdr->flags == 1) { hdr->next_free = a->page_free_list[hdr->cls]; a->page_free_list[hdr->cls] = hdr; }
        else { hdr->next_free = a->free_list[hdr->cls]; a->free_list[hdr->cls] = hdr; }
    }
    a->free_cnt++;
    arena_unlock(a);
}
static size_t arena_block_cap(arena_blk_hdr_t *hdr) {
    if ((hdr->cls & 0x80000000U) == 0) return 1ULL << (ARENA_MIN_SHIFT + hdr->cls);
    return ((size_t)(hdr->cls & 0x7FFFFFFFU)) << 12;
}
void *ngx_mt_arena_alloc(size_t size) {
    if (t_cur_arena != NULL) { void *p = arena_alloc_from(t_cur_arena, size, 32); if (p) return p; }
    return malloc(size);
}
void *ngx_mt_arena_memalign(size_t alignment, size_t size) {
    if (t_cur_arena != NULL) {
        if (alignment <= 32) { void *p = arena_alloc_from(t_cur_arena, size, 32); if (p) return p; }
        else {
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
                size_t cap = (cls >= 0) ? (1ULL << (ARENA_MIN_SHIFT + cls)) : ((size + 4095ULL) & ~4095ULL);
                size_t req_align = (alignment <= 4096) ? 4096 : alignment;
                size_t hdr_sz = sizeof(arena_blk_hdr_t);
                size_t payload_off = (a->bump + hdr_sz + req_align - 1) & ~(req_align - 1);
                size_t end_off = (payload_off + cap + 31ULL) & ~31ULL;
                if (end_off <= a->size) {
                    arena_blk_hdr_t *hdr = (arena_blk_hdr_t *)(a->base + payload_off - hdr_sz);
                    hdr->magic = ARENA_MAGIC;
                    hdr->cls   = (cls >= 0 && alignment <= 4096) ? (uint32_t)cls : (0x80000000U | (uint32_t)((cap + 4095ULL) >> 12));
                    hdr->flags = 1;
                    hdr->next_free = NULL;
                    hdr->req_size = (uint64_t)size;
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
    if (size == 0) { ngx_mt_arena_free(ptr); return NULL; }
    if (t_cur_arena != NULL) {
        uintptr_t p = (uintptr_t)ptr;
        if (p >= t_cur_arena->base + 4096 && p < t_cur_arena->base + t_cur_arena->size) {
            arena_blk_hdr_t *hdr = ((arena_blk_hdr_t *)ptr) - 1;
            if (hdr->magic == ARENA_MAGIC) {
                size_t old_cap = arena_block_cap(hdr);
                if (size <= old_cap) { hdr->req_size = (uint64_t)size; return ptr; }
                void *np = ngx_mt_arena_alloc(size);
                if (!np) return NULL;
                memcpy(np, ptr, old_cap);
                arena_free_ptr(t_cur_arena, ptr);
                return np;
            }
        }
        if (g_master_shared_arena && p >= g_master_shared_arena->base + 4096 && p < g_master_shared_arena->base + g_master_shared_arena->size) {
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
        if (p >= t_cur_arena->base + 4096 && p < t_cur_arena->base + t_cur_arena->size) { arena_free_ptr(t_cur_arena, ptr); return; }
        if (g_master_shared_arena && p >= g_master_shared_arena->base && p < g_master_shared_arena->base + g_master_shared_arena->size) return;
        if (t_worker_id >= 0) return;
    }
    if (g_master_shared_arena && p >= g_master_shared_arena->base + 4096 && p < g_master_shared_arena->base + g_master_shared_arena->size) {
        arena_free_ptr(g_master_shared_arena, ptr);
        return;
    }
    free(ptr);
}
int ngx_mt_in_worker_arena(void) { return (t_worker_id >= 0); }
static void *ossl_arena_malloc(size_t n, const char *f, int l) { (void)f; (void)l; return ngx_mt_arena_alloc(n); }
static void *ossl_arena_realloc(void *a, size_t n, const char *f, int l) { (void)f; (void)l; return ngx_mt_arena_realloc(a, n); }
static void ossl_arena_free(void *a, const char *f, int l) { (void)f; (void)l; ngx_mt_arena_free(a); }

/* ============================================================================
 * 4-Core SMP Shootdown Helper Threads & Background PD-ID Churner (Modes 1/2/3)
 * ============================================================================ */

typedef struct {
    int cpu;
    int is_churner;
} helper_arg_t;

static helper_arg_t g_helper_args[3];

static void *smp_helper_thread(void *raw) {
    helper_arg_t *arg = (helper_arg_t *)raw;
    ch_pin_cpu(arg->cpu);

    /* Mode 2 background rapid short-lived thread PD churner (never blocks Worker 0) */
    (void)mmp_set_ctl(MMP_CTL_USER_CFG);
    mmp_switch(&g_worker_dom);
    (void)mmp_set_ctl(MMP_CTL_EN | MMP_CTL_USER_CFG);

    __sync_fetch_and_add(&g_smp_ready, 1);

    uint32_t pmax = g_cfg_pdid_max;
    if (pmax < 4) pmax = 4;
    if (pmax > 65500) pmax = 65500;
    uint32_t next_id = 32;
    uint64_t tmpl_pa = g_tmpl_dom.l0_pa;
    uint64_t w_pa    = g_worker_dom.l0_pa;
    uint16_t w_pdid  = g_worker_dom.pdid;
    volatile uint64_t *o0 = g_tmpl_objs[0];
    volatile uint64_t *o1 = g_tmpl_objs[1];
    volatile uint64_t *o2 = g_tmpl_objs[2];
    volatile uint64_t *o3 = g_tmpl_objs[3];
    volatile uint64_t sink = 0;
    uint32_t iter = 0;

    g_churn_start_cyc = ch_rdcycle();
    while (!g_smp_stop) {
        uint16_t pd = (uint16_t)(next_id++);
        /* Switch to short-lived PD and touch 4 small working-set objects */
        mmp_switch_raw(pd, tmpl_pa);
        sink += o0[0] + o1[0] + o2[0] + o3[0];
        mmp_switch_raw(w_pdid, w_pa);
        g_churn_total_pds++;

        if (g_cfg_churn_delay > 0) {
            uint64_t d0 = ch_rdcycle();
            while (ch_rdcycle() - d0 < g_cfg_churn_delay) {
                __asm__ __volatile__("" ::: "memory");
            }
        }

        if (next_id >= 32U + pmax) {
            /* PD-ID space exhausted -> wrap around! Flush local PLB & signal Victim Worker 0 */
            next_id = 32;
            mmp_flush_all();
            __sync_fetch_and_add(&g_wrap_epoch, 1ULL);
            g_churn_total_wraps++;
            g_churn_last_cyc = ch_rdcycle();
        }
        /* Yield periodically so we never starve Worker 0 even if co-scheduled on same hart */
        if ((++iter & 63U) == 0U) {
            sched_yield();
        }
    }
    (void)sink;

    (void)mmp_set_ctl(0);
    return NULL;
}

static inline uint64_t trigger_wrap_flush(void) {
    uint64_t t0 = ch_rdcycle();
    if (g_cfg_smp_flush && g_shootdown_pg != NULL) {
        /* Real 4-core OS cross-core IPI shootdown (mprotect -> SBI RFENCE) + local PLB flush */
        int prot = g_shootdown_prot ? (PROT_READ | PROT_WRITE) : PROT_READ;
        g_shootdown_prot ^= 1;
        (void)mprotect(g_shootdown_pg, 4096, prot);
        mmp_flush_all();
    } else {
        mmp_flush_all();
    }
    return ch_rdcycle() - t0;
}

/* ============================================================================
 * Mode 3: Controlled In-Worker PD-ID Wrap-Around Sweep (pdid_max = 16..65536)
 * ============================================================================ */

static void run_mode3_pd_sweep(void) {
    /* Allocate 4 KiB cipher-like working buffer + 4 subpage objects */
    uint8_t *buf = (uint8_t *)ngx_mt_arena_memalign(4096, 16384);
    memset(buf, 0x5A, 16384);
    volatile uint64_t sink = 0;

    char out[8192];
    int pos = 0;
    pos += snprintf(out + pos, sizeof(out) - (size_t)pos,
        "# MMP PD-ID Consumption & Wrap-Around Sweep (VCU118 AstroposMMP @ 1.0 GHz)\n"
        "# smp_helpers=%d\n", g_num_helpers);

    /* Part A: Rapid Short-Lived PD Churn across pdid_max (1-core local flush & 4-core OS SMP IPI) */
    const uint32_t pmax_list[] = {16, 64, 256, 512, 1024, 4096, 65500};
    const int npmax = (int)(sizeof(pmax_list) / sizeof(pmax_list[0]));

    for (int smp = 0; smp <= 1; smp++) {
        g_cfg_smp_flush = smp;
        for (int pi = 0; pi < npmax; pi++) {
            uint32_t pmax = pmax_list[pi];
            /* For local flush run full 70,000 (>16-bit 65,536!); for OS IPI run 8,192..70,000 */
            uint32_t n_churn = (smp == 0) ? 70000U : ((pmax <= 4096U) ? 8192U : 70000U);
            uint32_t next_id = 32;
            uint64_t wraps = 0, wrap_cyc = 0;
            uint64_t tmpl_pa = g_tmpl_dom.l0_pa;
            uint64_t w_pa    = g_worker_dom.l0_pa;
            uint16_t w_pdid  = g_worker_dom.pdid;
            volatile uint64_t *o0 = g_tmpl_objs[0];
            volatile uint64_t *o1 = g_tmpl_objs[1];
            volatile uint64_t *o2 = g_tmpl_objs[2];
            volatile uint64_t *o3 = g_tmpl_objs[3];

            mmp_flush_all();
            mmp_stats_t s0, s1;
            mmp_read_stats_fast(&s0);
            uint64_t t0 = ch_rdcycle();

            for (uint32_t i = 0; i < n_churn; i++) {
                uint16_t pd = (uint16_t)(next_id++);
                /* Short-lived thread executes in its own PD, touches 4 objects */
                mmp_switch_raw(pd, tmpl_pa);
                sink += o0[0] + o1[0] + o2[0] + o3[0];
                /* Return to long-lived Nginx Worker PD & touch 4 worker pages (victim!) */
                mmp_switch_raw(w_pdid, w_pa);
                for (int p = 0; p < 4; p++) {
                    sink += ((volatile uint64_t *)(buf + p * 4096))[0];
                }
                if (next_id >= 32U + pmax) {
                    next_id = 32;
                    wrap_cyc += trigger_wrap_flush();
                    wraps++;
                }
            }

            uint64_t tot_cyc = ch_rdcycle() - t0;
            mmp_read_stats_fast(&s1);

            uint64_t dhit  = s1.hit - s0.hit;
            uint64_t dmiss = s1.miss - s0.miss;
            uint64_t dwalk = s1.walk_loads - s0.walk_loads;
            uint64_t dflsh = s1.plb_flush - s0.plb_flush;

            pos += snprintf(out + pos, sizeof(out) - (size_t)pos,
                "SWEEP_TMPL smp=%d pdid_max=%u n=%u tot_cyc=%llu cyc_per_pd=%.2f "
                "wraps=%llu wrap_cyc=%llu cyc_per_wrap=%.2f "
                "hit=%llu miss=%llu miss_per_pd=%.2f walk=%llu flushes=%llu\n",
                smp, pmax, n_churn,
                (unsigned long long)tot_cyc, (double)tot_cyc / (double)n_churn,
                (unsigned long long)wraps, (unsigned long long)wrap_cyc,
                wraps ? ((double)wrap_cyc / (double)wraps) : 0.0,
                (unsigned long long)dhit, (unsigned long long)dmiss,
                (double)dmiss / (double)n_churn,
                (unsigned long long)dwalk, (unsigned long long)dflsh);
        }
    }

    /* Part B: Pure Victim Worker Refill Penalty per Wrap (16-page Nginx worker WSS) */
    {
        uint8_t *wbuf = (uint8_t *)ngx_mt_arena_memalign(4096, 65536);
        memset(wbuf, 0x33, 65536);
        mmp_switch(&g_worker_dom);
        /* Warm up 16 pages in PLB */
        for (int p = 0; p < 16; p++) sink += ((volatile uint64_t *)(wbuf + p * 4096))[0];

        const int R = 2000;
        mmp_stats_t a0, a1;
        mmp_read_stats_fast(&a0);
        uint64_t t0 = ch_rdcycle();
        for (int r = 0; r < R; r++) {
            for (int p = 0; p < 16; p++) sink += ((volatile uint64_t *)(wbuf + p * 4096))[0];
        }
        uint64_t warm_cyc = ch_rdcycle() - t0;
        mmp_read_stats_fast(&a1);

        /* Now flush PLB before each 16-page access (cold victim refill) */
        mmp_stats_t b0, b1;
        mmp_read_stats_fast(&b0);
        uint64_t t1 = ch_rdcycle();
        for (int r = 0; r < R; r++) {
            mmp_flush_all();
            for (int p = 0; p < 16; p++) sink += ((volatile uint64_t *)(wbuf + p * 4096))[0];
        }
        uint64_t cold_cyc = ch_rdcycle() - t1;
        mmp_read_stats_fast(&b1);

        pos += snprintf(out + pos, sizeof(out) - (size_t)pos,
            "VICTIM_16P warm_cyc_per_iter=%.2f warm_miss=%llu "
            "cold_cyc_per_iter=%.2f cold_miss=%llu refill_penalty_cyc=%.2f miss_per_wrap=%.2f\n",
            (double)warm_cyc / (double)R, (unsigned long long)(a1.miss - a0.miss),
            (double)cold_cyc / (double)R, (unsigned long long)(b1.miss - b0.miss),
            (double)(cold_cyc - warm_cyc) / (double)R,
            (double)(b1.miss - b0.miss) / (double)R);
    }

    /* Part C: Full Fresh Table Build + PD-ID Wrap (N=300, pdid_max=16 vs 256) */
    for (int pi = 0; pi < 2; pi++) {
        uint32_t pmax = (pi == 0) ? 16 : 256;
        uint32_t N_FRESH = 300;
        uint32_t next_id = 32;
        uint64_t wraps = 0, wrap_cyc = 0, build_cyc = 0;
        uint64_t w_pa = g_worker_dom.l0_pa;
        uint16_t w_pdid = g_worker_dom.pdid;
        g_cfg_smp_flush = 1;

        mmp_flush_all();
        mmp_stats_t s0, s1;
        mmp_read_stats_fast(&s0);
        uint64_t t0 = ch_rdcycle();
        volatile uint64_t *o0 = g_tmpl_objs[0];
        volatile uint64_t *o1 = g_tmpl_objs[1];
        volatile uint64_t *o2 = g_tmpl_objs[2];
        for (uint32_t i = 0; i < N_FRESH; i++) {
            uint16_t pd = (uint16_t)(next_id++);
            uint64_t tb0 = ch_rdcycle();
            g_mmp_pool.used = g_scratch_off;
            mmp_domain_t fd = {0};
            (void)mmp_domain_init(&fd, &g_mmp_pool, pd, MMP_PERM_NONE);
            (void)mmp_set_perm(&fd, (const void *)g_code_base, (size_t)g_code_len, MMP_PERM_RWX);
            (void)mmp_set_perm(&fd, g_worker_stacks[0], NGX_MT_STACK_SIZE, MMP_PERM_RW);
            (void)mmp_set_perm(&fd, (const void *)o0, 168, MMP_PERM_RW);
            (void)mmp_set_perm(&fd, (const void *)o1, 728, MMP_PERM_RW);
            (void)mmp_set_perm(&fd, (const void *)o2, 1024, MMP_PERM_RW);
            build_cyc += ch_rdcycle() - tb0;

            mmp_switch_raw(pd, fd.l0_pa);
            sink += o0[0] + o1[0] + o2[0];
            mmp_switch_raw(w_pdid, w_pa);
            if (next_id >= 32U + pmax) {
                next_id = 32;
                wrap_cyc += trigger_wrap_flush();
                wraps++;
            }
        }
        uint64_t tot_cyc = ch_rdcycle() - t0;
        mmp_read_stats_fast(&s1);
        pos += snprintf(out + pos, sizeof(out) - (size_t)pos,
            "SWEEP_FRESH smp=%d pdid_max=%u n=%u tot_cyc=%llu build_cyc_per_pd=%.1f "
            "wraps=%llu cyc_per_wrap=%.1f miss_per_pd=%.2f walk_per_pd=%.2f\n",
            g_cfg_smp_flush, pmax, N_FRESH, (unsigned long long)tot_cyc,
            (double)build_cyc / (double)N_FRESH,
            (unsigned long long)wraps,
            wraps ? ((double)wrap_cyc / (double)wraps) : 0.0,
            (double)(s1.miss - s0.miss) / (double)N_FRESH,
            (double)(s1.walk_loads - s0.walk_loads) / (double)N_FRESH);
    }

    (void)sink;
    int fd = open("/tmp/nginx_mmp_pd_sweep.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) { (void)write(fd, out, (size_t)pos); close(fd); }
    (void)write(1, out, (size_t)pos);
}

/* ============================================================================
 * Dump Live Nginx PD-Churn Stats to /tmp/nginx_mmp_churn_stats.txt
 * ============================================================================ */

static void dump_churn_stats(void) {
    mmp_stats_t st;
    memset(&st, 0, sizeof(st));
    mmp_read_stats_fast(&st);

    uint64_t reqs  = g_tot_reqs;
    uint64_t calls = g_tot_calls;
    uint64_t churn_elapsed = (g_churn_last_cyc > g_churn_start_cyc)
                                 ? (g_churn_last_cyc - g_churn_start_cyc) : 0ULL;

    char buf[1024];
    int n = snprintf(buf, sizeof(buf),
        "mode=%d pdid_max=%u churn_n=%u build_tbl=%d smp_flush=%d "
        "reqs=%llu req_cpu_cyc=%llu req_wall_cyc=%llu "
        "calls=%llu bytes=%llu setup_cyc=%llu churn_cyc=%llu wrap_cyc=%llu "
        "cipher_cyc=%llu td_cyc=%llu pds=%llu wraps=%llu victim_flushes=%llu tbl_bytes=%llu "
        "bg_pds=%llu bg_wraps=%llu bg_elapsed_cyc=%llu "
        "hw_hit=%llu hw_miss=%llu walk_loads=%llu dom_switch=%llu plb_flush=%llu hw_fault=%llu\n",
        g_cfg_mode, g_cfg_pdid_max, g_cfg_churn_n, g_cfg_build_tbl, g_cfg_smp_flush,
        (unsigned long long)reqs, (unsigned long long)g_tot_req_cpu, (unsigned long long)g_tot_req_wall,
        (unsigned long long)calls, (unsigned long long)g_tot_bytes,
        (unsigned long long)g_tot_setup_cyc, (unsigned long long)g_tot_churn_cyc,
        (unsigned long long)g_tot_wrap_cyc, (unsigned long long)g_tot_cipher_cyc,
        (unsigned long long)g_tot_td_cyc, (unsigned long long)g_tot_pds,
        (unsigned long long)g_tot_wraps, (unsigned long long)g_tot_victim_flushes,
        (unsigned long long)g_tot_tbl_bytes,
        (unsigned long long)g_churn_total_pds, (unsigned long long)g_churn_total_wraps,
        (unsigned long long)churn_elapsed,
        (unsigned long long)st.hit, (unsigned long long)st.miss,
        (unsigned long long)st.walk_loads, (unsigned long long)st.dom_switch,
        (unsigned long long)st.plb_flush, (unsigned long long)st.fault);

    int fd = open("/tmp/nginx_mmp_churn_stats.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0 && n > 0) { (void)write(fd, buf, (size_t)n); close(fd); }
}

/* ============================================================================
 * Per-Request Hooks (compatible with ngx_*_prof.o)
 * ============================================================================ */

static inline void check_victim_wrap_epoch(void) {
    if (g_cfg_mode == 2) {
        uint64_t cur = g_wrap_epoch;
        if (cur != t_local_epoch) {
            uint64_t t0 = ch_rdcycle();
            mmp_flush_all();
            g_tot_wrap_cyc += (ch_rdcycle() - t0);
            t_local_epoch = cur;
            g_tot_victim_flushes++;
        }
    }
}

void ngx_req_prof_ev_enter(void) {
    if (t_worker_id != 0) return;
    t_req_finished = 0;
    check_victim_wrap_epoch();
    uint64_t now = ch_rdcycle();
    t_in_ev = 1;
    if (t_req_active) t_req_slice_t0 = now;
}

void ngx_req_prof_ev_exit(void) {
    if (t_worker_id != 0 || !t_in_ev) return;
    uint64_t now = ch_rdcycle();
    t_in_ev = 0;
    if (t_req_active) t_req_cpu_cyc += (now - t_req_slice_t0);
    if (t_req_finished) dump_churn_stats();
}

void ngx_req_prof_recv_begin(int is_https) {
    (void)is_https;
    if (t_worker_id != 0 || t_req_active) return;
    t_req_tentative = 1;
    t_req_cpu_cyc = 0;
    uint64_t now = ch_rdcycle();
    t_req_start_cyc = now;
    t_req_slice_t0  = now;
}

void ngx_req_prof_recv_end(ssize_t n) {
    if (t_worker_id != 0 || !t_req_tentative) return;
    t_req_tentative = 0;
    if (n > 0) t_req_active = 1;
}

void ngx_req_prof_req_created(void *c, void *r, int is_https, uint64_t num) {
    (void)c; (void)r; (void)is_https; (void)num;
}

void ngx_req_prof_req_free_begin(void *r, void *p, const void *cb, size_t cl, uint64_t sb) {
    (void)r; (void)p; (void)cb; (void)cl; (void)sb;
}

void ngx_req_prof_req_free_end(void) {
    if (t_worker_id != 0 || !t_req_active) return;
    uint64_t now = ch_rdcycle();
    t_req_cpu_cyc += (now - t_req_slice_t0);
    uint64_t wall = now - t_req_start_cyc;
    t_req_active = 0;
    t_req_finished = 1;
    g_tot_reqs++;
    g_tot_req_cpu  += t_req_cpu_cyc;
    g_tot_req_wall += wall;
}

void ngx_req_prof_palloc_large(void *p, void *a, size_t s) { (void)p; (void)a; (void)s; }
void ngx_req_prof_conn_init(void *c, int h) { (void)c; (void)h; }
void ngx_req_prof_hs_enter(void *c) { (void)c; }
void ngx_req_prof_hs_exit(void *c, int done) { (void)c; (void)done; }

/* ============================================================================
 * Per-Request TLS Isolation Wrapper with MMP PD Consumption & Wrap-Around
 * ============================================================================ */

int ngx_mt_run_isolated_request(ngx_mt_cipher_fn_t fn,
                                void *ctx, size_t ctx_sz,
                                void *gctx, size_t gctx_sz,
                                void *iv, size_t iv_len,
                                unsigned char *out,
                                const unsigned char *in,
                                size_t len)
{
    if (t_worker_id != 0) {
        return fn(ctx, out, in, len);
    }

    uint16_t w_pdid = g_worker_dom.pdid;
    uint64_t w_pa   = g_worker_dom.l0_pa;
    int iv_ext = (iv != NULL && iv_len > 0 &&
                  ((uintptr_t)iv < (uintptr_t)ctx || (uintptr_t)iv >= (uintptr_t)ctx + ctx_sz) &&
                  ((uintptr_t)iv < (uintptr_t)gctx || (uintptr_t)iv >= (uintptr_t)gctx + gctx_sz));

    uint64_t setup_c = 0, churn_c = 0, wrap_c = 0, cipher_c = 0, td_c = 0;
    int rv;

    if (g_cfg_mode == 0 || g_cfg_mode == 2) {
        /* Mode 0 (Baseline) & Mode 2 (Victim Worker 0 under background PD churner):
         * Warm persistent Worker PD (10) + Reusable Request PD (20) */
        check_victim_wrap_epoch();

        uint64_t t0 = ch_rdcycle();
        int changed = 0;
        if (t_prev_ctx != (uintptr_t)ctx) {
            if (t_prev_ctx) (void)mmp_set_perm(&g_req_dom, (const void *)t_prev_ctx, ctx_sz, MMP_PERM_NONE);
            (void)mmp_set_perm(&g_req_dom, ctx, ctx_sz, MMP_PERM_RW);
            t_prev_ctx = (uintptr_t)ctx;
            changed = 1;
        }
        if (t_prev_gctx != (uintptr_t)gctx) {
            if (t_prev_gctx) (void)mmp_set_perm(&g_req_dom, (const void *)t_prev_gctx, gctx_sz, MMP_PERM_NONE);
            (void)mmp_set_perm(&g_req_dom, gctx, gctx_sz, MMP_PERM_RW);
            t_prev_gctx = (uintptr_t)gctx;
            changed = 1;
        }
        if (iv_ext && (t_prev_iv != (uintptr_t)iv || t_prev_iv_len != iv_len)) {
            if (t_prev_iv) (void)mmp_set_perm(&g_req_dom, (const void *)t_prev_iv, t_prev_iv_len, MMP_PERM_NONE);
            (void)mmp_set_perm(&g_req_dom, iv, iv_len, MMP_PERM_RW);
            t_prev_iv = (uintptr_t)iv;
            t_prev_iv_len = iv_len;
            changed = 1;
        }
        if (out && len > 0 && (t_prev_out != (uintptr_t)out || t_prev_out_len != len)) {
            if (t_prev_out) (void)mmp_set_perm(&g_req_dom, (const void *)t_prev_out, t_prev_out_len, MMP_PERM_NONE);
            (void)mmp_set_perm(&g_req_dom, out, len, MMP_PERM_RW);
            t_prev_out = (uintptr_t)out;
            t_prev_out_len = len;
            changed = 1;
        }
        if (changed) mmp_flush_pdid(g_req_dom.pdid);
        uint64_t r_pa = g_req_dom.l0_pa;
        setup_c = ch_rdcycle() - t0;

        uint64_t tc0 = ch_rdcycle();
        mmp_switch_raw(g_req_dom.pdid, r_pa);
        rv = fn(ctx, out, in, len);
        mmp_switch_raw(w_pdid, w_pa);
        cipher_c = ch_rdcycle() - tc0;

        check_victim_wrap_epoch();

    } else {
        /* Mode 1: Rapid short-lived PD create/destroy per request/call,
         * consuming monotonic PD-IDs [32 .. 32 + pdid_max - 1] and triggering
         * global PLB flush (local or 4-core SMP) upon PD-ID exhaustion/wrap-around! */
        uint32_t pmax = g_cfg_pdid_max;
        if (pmax < 2) pmax = 2;
        if (pmax > 65500) pmax = 65500;
        volatile uint64_t sink = 0;

        /* 1. Optional short-lived sub-task PD churn (churn_n - 1 extra PDs) */
        if (g_cfg_churn_n > 1) {
            uint64_t tch0 = ch_rdcycle();
            uint64_t tmpl_pa = g_tmpl_dom.l0_pa;
            volatile uint64_t *o0 = g_tmpl_objs[0];
            volatile uint64_t *o1 = g_tmpl_objs[1];
            volatile uint64_t *o2 = g_tmpl_objs[2];
            volatile uint64_t *o3 = g_tmpl_objs[3];
            for (uint32_t k = 0; k < g_cfg_churn_n - 1U; k++) {
                uint16_t pd = (uint16_t)(g_next_pdid++);
                g_tot_pds++;
                if (g_cfg_build_tbl) {
                    g_mmp_pool.used = g_scratch_off;
                    mmp_domain_t fd = {0};
                    (void)mmp_domain_init(&fd, &g_mmp_pool, pd, MMP_PERM_NONE);
                    (void)mmp_set_perm(&fd, (const void *)g_code_base, (size_t)g_code_len, MMP_PERM_RWX);
                    (void)mmp_set_perm(&fd, g_worker_stacks[0], NGX_MT_STACK_SIZE, MMP_PERM_RW);
                    (void)mmp_set_perm(&fd, (const void *)o0, 168, MMP_PERM_RW);
                    (void)mmp_set_perm(&fd, (const void *)o1, 728, MMP_PERM_RW);
                    (void)mmp_set_perm(&fd, (const void *)o2, 128, MMP_PERM_RW);
                    (void)mmp_set_perm(&fd, (const void *)o3, 128, MMP_PERM_RW);
                    g_tot_tbl_bytes += (g_mmp_pool.used - g_scratch_off);
                    mmp_switch_raw(pd, fd.l0_pa);
                } else {
                    mmp_switch_raw(pd, tmpl_pa);
                }
                sink += o0[0] + o1[0] + o2[0] + o3[0];
                mmp_switch_raw(w_pdid, w_pa);

                if (g_next_pdid >= 32ULL + (uint64_t)pmax) {
                    g_next_pdid = 32ULL;
                    wrap_c += trigger_wrap_flush();
                    g_tot_wraps++;
                }
            }
            churn_c = (ch_rdcycle() - tch0) - wrap_c;
        }
        (void)sink;

        /* 2. Execute the actual HTTPS request's TLS cipher in a fresh monotonic PD-ID */
        uint16_t req_pd = (uint16_t)(g_next_pdid++);
        g_tot_pds++;
        uint64_t run_pa = 0;

        uint64_t t0 = ch_rdcycle();
        if (g_cfg_build_tbl) {
            g_mmp_pool.used = g_scratch_off;
            mmp_domain_t fd = {0};
            (void)mmp_domain_init(&fd, &g_mmp_pool, req_pd, MMP_PERM_NONE);
            (void)mmp_set_perm(&fd, (const void *)g_code_base, (size_t)g_code_len, MMP_PERM_RWX);
            (void)mmp_set_perm(&fd, g_worker_stacks[0], NGX_MT_STACK_SIZE, MMP_PERM_RW);
            (void)mmp_set_perm(&fd, ctx, ctx_sz, MMP_PERM_RW);
            (void)mmp_set_perm(&fd, gctx, gctx_sz, MMP_PERM_RW);
            if (iv_ext) (void)mmp_set_perm(&fd, iv, iv_len, MMP_PERM_RW);
            if (out && len) (void)mmp_set_perm(&fd, out, len, MMP_PERM_RW);
            g_tot_tbl_bytes += (g_mmp_pool.used - g_scratch_off);
            run_pa = fd.l0_pa;
        } else {
            /* Template table: only update changed pointers (or reuse table), fresh PD-ID -> cold PLB! */
            if (t_prev_ctx != (uintptr_t)ctx) {
                if (t_prev_ctx) (void)mmp_set_perm(&g_req_dom, (const void *)t_prev_ctx, ctx_sz, MMP_PERM_NONE);
                (void)mmp_set_perm(&g_req_dom, ctx, ctx_sz, MMP_PERM_RW);
                t_prev_ctx = (uintptr_t)ctx;
            }
            if (t_prev_gctx != (uintptr_t)gctx) {
                if (t_prev_gctx) (void)mmp_set_perm(&g_req_dom, (const void *)t_prev_gctx, gctx_sz, MMP_PERM_NONE);
                (void)mmp_set_perm(&g_req_dom, gctx, gctx_sz, MMP_PERM_RW);
                t_prev_gctx = (uintptr_t)gctx;
            }
            if (iv_ext && (t_prev_iv != (uintptr_t)iv || t_prev_iv_len != iv_len)) {
                if (t_prev_iv) (void)mmp_set_perm(&g_req_dom, (const void *)t_prev_iv, t_prev_iv_len, MMP_PERM_NONE);
                (void)mmp_set_perm(&g_req_dom, iv, iv_len, MMP_PERM_RW);
                t_prev_iv = (uintptr_t)iv;
                t_prev_iv_len = iv_len;
            }
            if (out && len > 0 && (t_prev_out != (uintptr_t)out || t_prev_out_len != len)) {
                if (t_prev_out) (void)mmp_set_perm(&g_req_dom, (const void *)t_prev_out, t_prev_out_len, MMP_PERM_NONE);
                (void)mmp_set_perm(&g_req_dom, out, len, MMP_PERM_RW);
                t_prev_out = (uintptr_t)out;
                t_prev_out_len = len;
            }
            run_pa = g_req_dom.l0_pa;
        }
        setup_c = ch_rdcycle() - t0;

        uint64_t tc0 = ch_rdcycle();
        mmp_switch_raw(req_pd, run_pa);
        rv = fn(ctx, out, in, len);
        mmp_switch_raw(w_pdid, w_pa);
        cipher_c = ch_rdcycle() - tc0;

        /* Lazy PD-ID reclamation: only flush ALL when hardware PD-ID space wraps! */
        if (g_next_pdid >= 32ULL + (uint64_t)pmax) {
            g_next_pdid = 32ULL;
            uint64_t wc = trigger_wrap_flush();
            wrap_c += wc;
            td_c += wc;
            g_tot_wraps++;
        }
    }

    g_tot_calls++;
    g_tot_bytes      += (uint64_t)len;
    g_tot_setup_cyc  += setup_c;
    g_tot_churn_cyc  += churn_c;
    g_tot_wrap_cyc   += wrap_c;
    g_tot_cipher_cyc += cipher_c;
    g_tot_td_cyc     += td_c;
    return rv;
}

/* ============================================================================
 * Config Parsing, ELF Discovery & Worker Setup
 * ============================================================================ */

extern char __executable_start[];
extern char _edata[];
extern char _end[];
extern char **environ;

static void parse_cfg_file(void) {
    int fd = open("/tmp/mmp_churn_cfg", O_RDONLY);
    if (fd < 0) return;
    char buf[512];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return;
    buf[n] = '\0';
    char *p = buf;
    while (*p) {
        if (strncmp(p, "mode=", 5) == 0) g_cfg_mode = atoi(p + 5);
        else if (strncmp(p, "pdid_max=", 9) == 0) g_cfg_pdid_max = (uint32_t)atoi(p + 9);
        else if (strncmp(p, "churn_n=", 8) == 0) g_cfg_churn_n = (uint32_t)atoi(p + 8);
        else if (strncmp(p, "build_tbl=", 10) == 0) g_cfg_build_tbl = atoi(p + 10);
        else if (strncmp(p, "smp_flush=", 10) == 0) g_cfg_smp_flush = atoi(p + 10);
        else if (strncmp(p, "churn_delay=", 12) == 0) g_cfg_churn_delay = (uint32_t)atoi(p + 12);
        while (*p && *p != '\n' && *p != ' ') p++;
        while (*p == '\n' || *p == ' ' || *p == '\r') p++;
    }
}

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
            if ((ph[i].p_flags & PF_X) && g_elf_rx_len == 0) { g_elf_rx_base = start; g_elf_rx_len = end - start; }
            else if ((ph[i].p_flags & PF_W) && g_elf_rw_len == 0) { g_elf_rw_base = start; g_elf_rw_len = end - start; }
        }
    }
    g_code_base = (uintptr_t)__executable_start & ~4095ULL;
    g_code_len  = (((uintptr_t)_edata - g_code_base) + 4095ULL) & ~4095ULL;
    if (g_elf_rx_len == 0) { g_elf_rx_base = g_code_base; g_elf_rx_len = g_code_len; }
    if (g_elf_rw_len == 0) { g_elf_rw_base = g_code_base; g_elf_rw_len = (((uintptr_t)_end - g_code_base) + 4095ULL) & ~4095ULL; }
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
    parse_cfg_file();
    ngx_mt_mode = NGX_MT_MODE_PTHREAD;
    ngx_mt_sectest = 0;
    discover_elf_segments();
    g_brk_base = (uintptr_t)ch_sys_brk(0) & ~4095ULL;

    (void)mmp_pool_init(&g_mmp_pool, 2 * 1024 * 1024);
    mmp_reset_stats();
    (void)mmp_set_ctl(0);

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
void ngx_mt_begin_spawn_timer(int n) { ngx_mt_num_workers = n; }
void ngx_mt_fork_worker_ready(void) {}
void ngx_mt_wait_fork_workers_ready(int n) { (void)n; }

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
        ngx_listening_t *ls_copy = (ngx_listening_t *)ngx_mt_arena_alloc(sizeof(ngx_listening_t) * nls);
        if (!ls_copy) return NULL;
        memcpy(ls_copy, mcycle->listening.elts, sizeof(ngx_listening_t) * nls);
        for (size_t k = 0; k < nls; k++) ls_copy[k].connection = NULL;
        wc->listening.elts = ls_copy;
        wc->listening.pool = wc->pool;
    }
    wc->connections = NULL; wc->read_events = NULL; wc->write_events = NULL;
    wc->free_connections = NULL; wc->free_connection_n = 0;
    wc->reusable_connections_n = 0; ngx_queue_init(&wc->reusable_connections_queue);
    wc->files = NULL; wc->files_n = 0;
    return wc;
}

static void build_worker_mmp_domains(void) {
    /* 1. Worker 0 persistent domain (PDID=10) */
    (void)mmp_domain_init(&g_worker_dom, &g_mmp_pool, 10, MMP_PERM_NONE);
    (void)mmp_set_perm(&g_worker_dom, (const void *)g_code_base, (size_t)g_code_len, MMP_PERM_RWX);
    (void)mmp_set_perm(&g_worker_dom, (const void *)g_elf_rw_base, (size_t)g_elf_rw_len, MMP_PERM_RW);
    if (g_master_shared_arena) {
        (void)mmp_set_perm(&g_worker_dom, (const void *)g_master_shared_arena->base, g_master_shared_arena->size, MMP_PERM_RW);
    }
    (void)mmp_set_perm(&g_worker_dom, g_worker_stacks[0], NGX_MT_STACK_SIZE, MMP_PERM_RW);
    (void)mmp_set_perm(&g_worker_dom, (const void *)g_worker_arenas[0]->base, g_worker_arenas[0]->size, MMP_PERM_RW);
    (void)mmp_set_perm(&g_worker_dom, g_mmp_pool.base_va, g_mmp_pool.size, MMP_PERM_RW);
    if (g_shm_base && g_shm_len) (void)mmp_set_perm(&g_worker_dom, (const void *)g_shm_base, g_shm_len, MMP_PERM_RW);
    if (g_brk_end > g_brk_base) (void)mmp_set_perm(&g_worker_dom, (const void *)g_brk_base, (size_t)(g_brk_end - g_brk_base), MMP_PERM_RW);

    /* 2. Reusable request domain (PDID=20) */
    (void)mmp_domain_init(&g_req_dom, &g_mmp_pool, 20, MMP_PERM_NONE);
    (void)mmp_set_perm(&g_req_dom, (const void *)g_code_base, (size_t)g_code_len, MMP_PERM_RWX);
    (void)mmp_set_perm(&g_req_dom, g_worker_stacks[0], NGX_MT_STACK_SIZE, MMP_PERM_RW);

    /* 3. Short-lived thread template domain with 4 distinct sub-page objects (4B L4 leaves!) */
    uint8_t *obj_mem = (uint8_t *)mmap(NULL, 16384, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    for (int i = 0; i < 4; i++) {
        g_tmpl_objs[i] = (uint64_t *)(obj_mem + i * 4096 + 64);
        *g_tmpl_objs[i] = 0xCAFE0000ULL + (uint64_t)i;
    }
    (void)mmp_set_perm(&g_worker_dom, obj_mem, 16384, MMP_PERM_RW);
    (void)mmp_domain_init(&g_tmpl_dom, &g_mmp_pool, 30, MMP_PERM_NONE);
    (void)mmp_set_perm(&g_tmpl_dom, (const void *)g_code_base, (size_t)g_code_len, MMP_PERM_RWX);
    (void)mmp_set_perm(&g_tmpl_dom, (const void *)g_elf_rw_base, (size_t)g_elf_rw_len, MMP_PERM_RW);
    (void)mmp_set_perm(&g_tmpl_dom, g_worker_stacks[0], NGX_MT_STACK_SIZE, MMP_PERM_RW);
    for (int i = 0; i < 4; i++) {
        (void)mmp_set_perm(&g_tmpl_dom, g_tmpl_objs[i], 128, MMP_PERM_RW);
    }

    g_shootdown_pg = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_shootdown_pg != MAP_FAILED) {
        *(volatile uint64_t *)g_shootdown_pg = 0x12345678ULL;
        (void)mmp_set_perm(&g_worker_dom, g_shootdown_pg, 4096, MMP_PERM_RW);
    } else {
        g_shootdown_pg = NULL;
    }

    g_scratch_off = (g_mmp_pool.used + 4095ULL) & ~4095ULL;
}

static void *worker_thread_trampoline(void *raw) {
    worker_start_arg_t *arg = (worker_start_arg_t *)raw;
    int wid = arg->worker_id;
    ch_pin_cpu(0);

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
        if (wcycle->modules[i]->init_process && wcycle->modules[i]->init_process(wcycle) == NGX_ERROR) return NULL;
    }
    while (!g_mt_all_workers_launched) sched_yield();

    uintptr_t tp_val = 0;
    __asm__ __volatile__("mv %0, tp" : "=r"(tp_val));
    uintptr_t tls_lo = (tp_val - 4096ULL) & ~4095ULL;
    (void)mmp_set_perm(&g_worker_dom, (const void *)tls_lo, 32768, MMP_PERM_RW);
    (void)mmp_set_perm(&g_req_dom, (const void *)tls_lo, 32768, MMP_PERM_RW);
    (void)mmp_set_perm(&g_tmpl_dom, (const void *)tls_lo, 32768, MMP_PERM_RW);
    g_scratch_off = (g_mmp_pool.used + 4095ULL) & ~4095ULL;

    /* Spawn background churner thread ONLY for mode 2 (pre-map stack BEFORE pthread_create!) */
    if (g_cfg_mode == 2) {
        g_num_helpers = 1;
        g_smp_ready = 0;
        g_smp_stop = 0;
        void *hstk = mmap(NULL, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        (void)mmp_set_perm(&g_worker_dom, hstk, 65536, MMP_PERM_RW);
        (void)mmp_set_perm(&g_tmpl_dom, hstk, 65536, MMP_PERM_RW);
        g_scratch_off = (g_mmp_pool.used + 4095ULL) & ~4095ULL;
        g_helper_args[0].cpu = 1;
        g_helper_args[0].is_churner = 1;
        pthread_attr_t ha;
        pthread_attr_init(&ha);
        pthread_attr_setstack(&ha, hstk, 65536);
        pthread_create(&g_helper_tids[0], &ha, smp_helper_thread, &g_helper_args[0]);
        pthread_attr_destroy(&ha);
        while (g_smp_ready < 1) sched_yield();
    }

    (void)mmp_set_ctl(MMP_CTL_USER_CFG);
    mmp_flush_all();
    mmp_switch(&g_worker_dom);
    (void)mmp_set_ctl(MMP_CTL_EN | MMP_CTL_USER_CFG);
    mmp_reset_stats();

    __sync_fetch_and_add(&g_mt_workers_ready, 1);

    if (g_cfg_mode == 3) {
        run_mode3_pd_sweep();
        g_smp_stop = 1;
        for (int h = 0; h < g_num_helpers; h++) pthread_join(g_helper_tids[h], NULL);
        (void)mmp_set_ctl(0);
        _exit(0);
    }

    arg->loop_fn(wcycle, wid);

    g_smp_stop = 1;
    (void)mmp_set_ctl(0);
    return NULL;
}

int ngx_mt_start_worker_threads(ngx_cycle_t *master_cycle, int n_workers, ngx_mt_worker_loop_pt loop_fn) {
    (void)n_workers;
    ngx_mt_num_workers = 1;
    g_mt_workers_ready = 0;
    g_mt_all_workers_launched = 0;
    g_brk_end = ((uintptr_t)ch_sys_brk(0) + 65535ULL) & ~4095ULL;

    g_worker_arenas[0] = arena_create(NGX_MT_ARENA_SIZE, 0, 0);
    g_worker_stacks[0] = mmap(NULL, NGX_MT_STACK_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (!g_worker_arenas[0] || g_worker_stacks[0] == MAP_FAILED) return -1;

    build_worker_mmp_domains();

    g_worker_args[0].master_cycle = master_cycle;
    g_worker_args[0].worker_id    = 0;
    g_worker_args[0].loop_fn      = loop_fn;

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstack(&attr, g_worker_stacks[0], NGX_MT_STACK_SIZE);
    if (pthread_create(&g_worker_tids[0], &attr, worker_thread_trampoline, &g_worker_args[0]) != 0) {
        pthread_attr_destroy(&attr);
        return -1;
    }
    pthread_attr_destroy(&attr);

    g_mt_all_workers_launched = 1;
    while (g_mt_workers_ready < 1) sched_yield();
    dump_churn_stats();
    return 0;
}

void ngx_mt_note_request(void) {}
void ngx_mt_dump_stats(void) { dump_churn_stats(); }
void ngx_mt_stop_worker_threads(void) {
    g_smp_stop = 1;
    ngx_terminate = 1;
    dump_churn_stats();
    _exit(0);
}
