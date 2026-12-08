/*
 * Unified 3-Architecture In-Memory HTTP Nginx Isolation & Working Set Benchmark
 * (ngx_http_iso_unified.c)
 *
 * Runs the EXACT SAME in-memory pre-synthesized HTTP/1.1 Nginx workload across
 * all 6 payload sizes (0, 1, 4, 16, 64, 128 KB) on all 3 VCU118 bitstreams
 * (selected via /tmp/http_iso_arch: "mmp" | "v2" | "mpk"):
 *
 *   Part 1 (on AstroposMMP):
 *     - Baseline (MMP OFF) runtime (us/req, RPS) & exact software WSS
 *       (r->pool used/alloc, output_buffers large bytes, peak heap, priv 4K pages, objects)
 *     - Exact byte-level stack high-water mark via 32 KiB sentinel scan
 *     - Hardware 4 KiB-page DATA & CODE+DATA PLB footprint (hit/miss/mem_ops)
 *
 *   Part 2 (Pure Isolation Overhead — NO pthread_create, NO Spectre/BTB,
 *           NO TOCTOU/Move, NO Reentry, NO Non-Return/Watchdog):
 *     - AtroposV2  : SECTEST + BASELINE + Seg-Umode (fast CSR) + Seg-Smode (SYS_SEG_CTL)
 *     - AtroposMPK : SECTEST + BASELINE + MPK-Static (wrpkru) + MPK-Dynamic (pkey_mprotect+wrpkru)
 *     - AstroposMMP: SECTEST + BASELINE + MMP-Reuse (0 wrap)
 *                  + MMP-NoBuild+PDID (P=65500 NoWrap vs P=1024/256/64 under step=1/8/32, 4-core SMP)
 *                  + MMP-Fresh+PDID (Full 4-level table build + P=256 step=8, 4-core SMP)
 *
 * Writes machine-readable output to /tmp/nginx_http_iso_results.txt and exits.
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>
#include <ngx_http.h>
#include <ngx_mt_seg.h>
#include "ngx_req_prof.h"

#include <arpa/inet.h>
#include <elf.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <openssl/crypto.h>

#include "seg_iso.h"
#define ATROPOS_MPK_NO_POSIX_ALIASES 1
#include "mpk.h"
#include "mmp.h"

typedef int (*ngx_mt_cipher_fn_t)(void *ctx, unsigned char *out,
                                  const unsigned char *in, size_t len);

static inline uint64_t u_rdcycle(void) {
    uint64_t c;
    __asm__ __volatile__("rdcycle %0" : "=r"(c));
    return c;
}

static inline uint64_t u_sys_brk(uint64_t addr) {
    register uint64_t a0 __asm__("a0") = addr;
    register uint64_t a7 __asm__("a7") = 214;
    __asm__ __volatile__("ecall" : "+r"(a0) : "r"(a7) : "memory");
    return a0;
}

/* ============================================================================
 * Contiguous Meta Arena (Master + Worker) & Isolated Per-Request Private Arena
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

/* Combine master shared arena (4 MiB) + worker meta arena (8 MiB) into 1 contiguous 12 MiB region */
static uint8_t        *g_meta_region = NULL;
static size_t          g_meta_region_sz = 12U * 1024U * 1024U;
static ngx_mt_arena_t *g_master_shared_arena = NULL;
static ngx_mt_arena_t *g_worker_meta_arena   = NULL;

/* Dedicated per-request private arena (8 MiB, 4 KiB page-aligned blocks for clean MPK/Seg/MMP!) */
static ngx_mt_arena_t *g_req_priv_arena      = NULL;
static uintptr_t       g_req_arena_lo        = 0;
static uintptr_t       g_req_arena_hi        = 0;
static uint8_t        *g_req_victim_page     = NULL; /* For cross-request SECTEST */
static unsigned        g_seg_dyn_base        = 4;

static void           *g_worker_stacks[NGX_MT_MAX_WORKERS];
static pthread_t       g_worker_tids[NGX_MT_MAX_WORKERS];

static __thread ngx_mt_arena_t *t_cur_arena = NULL;
static __thread int             t_worker_id = -1;

int ngx_mt_mode = NGX_MT_MODE_PTHREAD;
int ngx_mt_sectest = 0;
int ngx_mt_num_workers = 0;

/* Architecture ID: 1=v2, 2=mpk, 3=mmp */
#define ARCH_V2  1
#define ARCH_MPK 2
#define ARCH_MMP 3
static int g_arch = ARCH_MMP;

/* Memory region bounds */
static uintptr_t g_elf_rx_base = 0, g_elf_rx_len = 0;
static uintptr_t g_elf_rw_base = 0, g_elf_rw_len = 0;
static uintptr_t g_code_base   = 0, g_code_len   = 0;
static uintptr_t g_brk_base    = 0, g_brk_end    = 0;
static uintptr_t g_shm_base    = 0;
static size_t    g_shm_len     = 0;
static uintptr_t g_tls_lo      = 0;
static uintptr_t g_tp_val      = 0;

static volatile int g_mt_workers_ready = 0;
static volatile int g_mt_all_workers_launched = 0;

/* ============================================================================
 * Per-Request Tracking & Active Isolation Mode State
 * ============================================================================ */

#define ISO_NONE           0
#define ISO_STACK_HWM      1
#define ISO_SEG_UMODE      10
#define ISO_SEG_SMODE      11
#define ISO_MPK_STATIC     20
#define ISO_MPK_DYNAMIC    21
#define ISO_MMP_4K_DATA    30
#define ISO_MMP_4K_CD      31
#define ISO_MMP_REUSE      32
#define ISO_MMP_NOBUILD    33
#define ISO_MMP_FRESH      34

static int      g_iso_mode      = ISO_NONE;
static int      g_use_req_arena = 0;
static int      g_req_compartment_active = 0;

#define MAX_REQ_OBJS 16
typedef struct {
    uintptr_t ptr;
    size_t    size;
    size_t    page_len;
} req_obj_t;

static req_obj_t g_req_objs[MAX_REQ_OBJS];
static int       g_req_obj_cnt = 0;

/* Software WSS trackers (collected per request) */
#define LARGE_REC_MAX 32
typedef struct { void *pool; void *alloc; size_t size; } large_rec_t;
static large_rec_t g_large_recs[LARGE_REC_MAX];
static int         g_large_cnt = 0;

static uint64_t g_wss_rpool_used_sum  = 0;
static uint64_t g_wss_rpool_alloc_sum = 0;
static uint64_t g_wss_large_b_sum     = 0;
static uint64_t g_wss_arena_peak_sum  = 0;
static uint64_t g_wss_priv_pages_sum  = 0;
static uint64_t g_wss_objs_sum        = 0;
static uint64_t g_wss_req_live        = 0;
static uint64_t g_wss_req_peak        = 0;
static uint32_t g_wss_stack_hwm_max   = 0;

/* MPK State */
static int      g_mpk_priv_key = 0;
static int      g_mpk_req_key  = 0;
static uint32_t g_mpk_worker_pkru = 0;
static uint32_t g_mpk_req_pkru    = 0;
static uint64_t g_mpk_mprotect_cnt = 0;

/* MMP State */
static mmp_pool_t   g_mmp_pool;
static mmp_domain_t g_mmp_alloc_dom;  /* PDID=5: full RW incl g_req_priv_arena (trusted allocator) */
static mmp_domain_t g_mmp_worker_dom; /* PDID=10: Worker domain (g_req_priv_arena = NONE) */
static mmp_domain_t g_mmp_req_dom;    /* PDID=20: Reusable / template Request domain */
static mmp_domain_t g_mmp_4k_dom;     /* PDID=15: Pure 4 KiB uniform-L3 domain for WSS PLB pass */
static size_t       g_mmp_scratch_off = 0;
static mmp_domain_t g_mmp_fresh_dom;
static uint16_t     g_mmp_cur_req_pdid = 20;
static uint64_t     g_mmp_cur_req_pa   = 0;
static mmp_domain_t *g_mmp_cur_req_dom = NULL;

static uint32_t g_mmp_pdid_max  = 65500;
static uint32_t g_mmp_pdid_step = 1;
static int      g_mmp_smp_flush = 1;
static uint64_t g_mmp_ctl_bits  = 0;
static uint64_t g_mmp_next_pdid = 32;
static void    *g_shootdown_pg  = NULL;
static int      g_shootdown_prot = 0;

/* Fine-grained per-trial isolation timing breakdown */
static uint64_t g_iso_grant_cyc  = 0;
static uint64_t g_iso_revoke_cyc = 0;
static uint64_t g_iso_wrap_cyc   = 0;
static uint64_t g_iso_wraps      = 0;

/* In-Memory Pre-Synthesized HTTP Transport State */
static const char *g_inmem_req_ptr = NULL;
static size_t      g_inmem_req_len = 0;
static int         g_inmem_pkt_pending = 0;
static uint64_t    g_inmem_resp_bytes = 0;
static uint64_t    g_inmem_reqs_done = 0;
static uint8_t     g_inmem_sink[32768];
static volatile uint64_t g_inmem_checksum = 0;

/* Security self-test state */
static __thread sigjmp_buf t_sec_jmp;
static __thread volatile int t_sec_caught_sig = 0;

/* ============================================================================
 * Arena Helpers
 * ============================================================================ */

static void arena_init_in_place(ngx_mt_arena_t *a, uintptr_t base, size_t size, int wid, int use_lock) {
    memset(a, 0, sizeof(*a));
    a->secret_canary = 0x5EC0000000000000ULL | (uint64_t)(wid + 1);
    a->worker_id = wid;
    a->use_lock  = use_lock;
    a->base = base;
    a->size = size;
    a->bump = 4096;
}

static void arena_lock(ngx_mt_arena_t *a) {
    if (!a->use_lock) return;
    while (__sync_lock_test_and_set(&a->lock, 1)) __asm__ __volatile__("" ::: "memory");
}
static void arena_unlock(ngx_mt_arena_t *a) {
    if (!a->use_lock) return;
    __sync_lock_release(&a->lock);
}

static int size_to_class(size_t sz) {
    size_t cap = (1ULL << ARENA_MIN_SHIFT);
    for (int c = 0; c < ARENA_NCLASSES; c++) {
        if (sz <= cap) return c;
        cap <<= 1;
    }
    return -1;
}

static void *arena_alloc_raw(ngx_mt_arena_t *a, size_t size, size_t align) {
    if (size == 0) size = 1;
    if (align < 32) align = 32;

    int cls = size_to_class(size);
    arena_blk_hdr_t *hdr = NULL;
    void *res = NULL;

    arena_lock(a);
    if (align <= 32) {
        if (cls >= 0 && a->free_list[cls] != NULL) {
            hdr = a->free_list[cls];
            a->free_list[cls] = hdr->next_free;
            hdr->next_free = NULL;
            hdr->req_size = (uint64_t)size;
            a->alloc_cnt++;
            res = (void *)(hdr + 1);
        } else {
            size_t cap = (cls >= 0) ? (1ULL << (ARENA_MIN_SHIFT + cls)) : ((size + 4095ULL) & ~4095ULL);
            size_t off = (a->bump + 31ULL) & ~31ULL;
            size_t total = sizeof(arena_blk_hdr_t) + cap;
            if (off + total <= a->size) {
                hdr = (arena_blk_hdr_t *)(a->base + off);
                hdr->magic = ARENA_MAGIC;
                hdr->cls   = (cls >= 0) ? (uint32_t)cls : (uint32_t)(0x80000000U | (uint32_t)(cap >> 12));
                hdr->flags = 0;
                hdr->next_free = NULL;
                hdr->req_size = (uint64_t)size;
                a->bump = off + total;
                a->alloc_cnt++;
                res = (void *)(hdr + 1);
            }
        }
    } else {
        /* 4 KiB page-aligned block (used for g_req_priv_arena so each block has disjoint 4 KiB pages!) */
        size_t req_align = (align <= 4096) ? 4096 : align;
        if (cls >= 0 && req_align == 4096 && a->page_free_list[cls] != NULL) {
            hdr = a->page_free_list[cls];
            a->page_free_list[cls] = hdr->next_free;
            hdr->next_free = NULL;
            hdr->req_size = (uint64_t)size;
            a->alloc_cnt++;
            res = (void *)(hdr + 1);
        } else {
            size_t cap = (cls >= 0) ? (1ULL << (ARENA_MIN_SHIFT + cls)) : ((size + 4095ULL) & ~4095ULL);
            size_t page_cap = (cap + 4095ULL) & ~4095ULL;
            size_t hdr_sz = sizeof(arena_blk_hdr_t);
            /* Leave 4 KiB gap so hdr sits in a separate guard page before payload! */
            size_t payload_off = (a->bump + hdr_sz + req_align - 1) & ~(req_align - 1);
            size_t end_off = (payload_off + page_cap + 4095ULL) & ~4095ULL;
            if (end_off <= a->size) {
                hdr = (arena_blk_hdr_t *)(a->base + payload_off - hdr_sz);
                hdr->magic = ARENA_MAGIC;
                hdr->cls   = (cls >= 0 && req_align == 4096)
                                 ? (uint32_t)cls
                                 : (0x80000000U | (uint32_t)(page_cap >> 12));
                hdr->flags = 1;
                hdr->next_free = NULL;
                hdr->req_size = (uint64_t)size;
                a->bump = end_off;
                a->alloc_cnt++;
                res = (void *)(a->base + payload_off);
            }
        }
    }
    arena_unlock(a);
    return res;
}

static void arena_free_raw(ngx_mt_arena_t *a, void *ptr) {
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

/* ============================================================================
 * Per-Object Isolation Grant / Revoke Hooks (AtroposV2 / MPK / MMP)
 * ============================================================================ */

static void iso_grant_req_obj(uintptr_t ptr, size_t size, size_t page_len) {
    int idx = g_req_obj_cnt;
    if (idx < MAX_REQ_OBJS) {
        g_req_objs[idx].ptr      = ptr;
        g_req_objs[idx].size     = size;
        g_req_objs[idx].page_len = page_len;
        g_req_obj_cnt++;
    }

    uint64_t t0 = u_rdcycle();
    if (g_iso_mode == ISO_SEG_UMODE) {
        unsigned slot = g_seg_dyn_base + (unsigned)idx;
        if (slot < 8U) {
            seg_user_set_slot(slot, (uint64_t)ptr, (uint64_t)size, SEG_PERM_RW);
        } else {
            (void)seg_user_insert((uint64_t)ptr, (uint64_t)size, SEG_PERM_RW);
        }
    } else if (g_iso_mode == ISO_SEG_SMODE) {
        unsigned slot = g_seg_dyn_base + (unsigned)idx;
        if (slot < 8U) {
            (void)seg_sys_set_slot(slot, (uint64_t)ptr, (uint64_t)size, SEG_PERM_RW);
        } else {
            (void)seg_sys_insert((uint64_t)ptr, (uint64_t)size, SEG_PERM_RW);
        }
    } else if (g_iso_mode == ISO_MPK_DYNAMIC) {
        (void)mpk_pkey_mprotect((void *)ptr, page_len, PROT_READ | PROT_WRITE, g_mpk_req_key);
        g_mpk_mprotect_cnt++;
    } else if (g_iso_mode == ISO_MMP_REUSE || g_iso_mode == ISO_MMP_NOBUILD || g_iso_mode == ISO_MMP_FRESH) {
        if (g_mmp_cur_req_dom != NULL) {
            (void)mmp_set_perm(g_mmp_cur_req_dom, (const void *)ptr, size, MMP_PERM_RW);
            if (g_iso_mode == ISO_MMP_REUSE) {
                mmp_flush_pdid(g_mmp_cur_req_pdid);
            }
        }
    }
    g_iso_grant_cyc += (u_rdcycle() - t0);
}

/* Trusted-runtime wrapper for per-request private arena allocations */
static void *alloc_from_req_priv_arena(size_t size) {
    /* Temporarily enter trusted allocator view (ONLY touches active arch's CSR!) */
    if (g_iso_mode == ISO_SEG_UMODE) {
        seg_user_set_en(0);
    } else if (g_iso_mode == ISO_SEG_SMODE) {
        (void)seg_sys_set_enable(SEG_CTL_TBL_EN);
    } else if (g_iso_mode == ISO_MPK_DYNAMIC) {
        wrpkru(0);
    } else if (g_iso_mode == ISO_MMP_REUSE || g_iso_mode == ISO_MMP_NOBUILD || g_iso_mode == ISO_MMP_FRESH) {
        mmp_switch(&g_mmp_alloc_dom);
    }

    void *p = arena_alloc_raw(g_req_priv_arena, size, 4096);
    if (p) {
        size_t page_len = (size + 4095ULL) & ~4095ULL;
        g_wss_req_live += (uint64_t)size;
        if (g_wss_req_live > g_wss_req_peak) g_wss_req_peak = g_wss_req_live;
        iso_grant_req_obj((uintptr_t)p, size, page_len);
    }

    /* Restore active request compartment enforcement */
    if (g_iso_mode == ISO_SEG_UMODE) {
        seg_user_set_en(1);
    } else if (g_iso_mode == ISO_SEG_SMODE) {
        (void)seg_sys_set_enable(SEG_CTL_EN | SEG_CTL_TBL_EN);
    } else if (g_iso_mode == ISO_MPK_DYNAMIC) {
        wrpkru(g_mpk_req_pkru);
    } else if (g_iso_mode == ISO_MMP_REUSE || g_iso_mode == ISO_MMP_NOBUILD || g_iso_mode == ISO_MMP_FRESH) {
        mmp_switch_raw(g_mmp_cur_req_pdid, g_mmp_cur_req_pa);
    }
    return p;
}

static void free_in_req_priv_arena(void *ptr) {
    if (g_iso_mode == ISO_SEG_UMODE) {
        seg_user_set_en(0);
    } else if (g_iso_mode == ISO_SEG_SMODE) {
        (void)seg_sys_set_enable(SEG_CTL_TBL_EN);
    } else if (g_iso_mode == ISO_MPK_DYNAMIC) {
        wrpkru(0);
    } else if (g_iso_mode == ISO_MMP_REUSE || g_iso_mode == ISO_MMP_NOBUILD || g_iso_mode == ISO_MMP_FRESH) {
        mmp_switch(&g_mmp_alloc_dom);
    }

    arena_blk_hdr_t *hdr = ((arena_blk_hdr_t *)ptr) - 1;
    if (hdr->magic == ARENA_MAGIC && g_wss_req_live >= hdr->req_size) {
        g_wss_req_live -= hdr->req_size;
    }
    arena_free_raw(g_req_priv_arena, ptr);

    if (g_iso_mode == ISO_SEG_UMODE) {
        seg_user_set_en(1);
    } else if (g_iso_mode == ISO_SEG_SMODE) {
        (void)seg_sys_set_enable(SEG_CTL_EN | SEG_CTL_TBL_EN);
    } else if (g_iso_mode == ISO_MPK_DYNAMIC) {
        wrpkru(g_req_compartment_active ? g_mpk_req_pkru : g_mpk_worker_pkru);
    } else if (g_iso_mode == ISO_MMP_REUSE || g_iso_mode == ISO_MMP_NOBUILD || g_iso_mode == ISO_MMP_FRESH) {
        if (g_req_compartment_active) mmp_switch_raw(g_mmp_cur_req_pdid, g_mmp_cur_req_pa);
        else mmp_switch(&g_mmp_worker_dom);
    }
}

void *ngx_mt_arena_alloc(size_t size) {
    if (t_worker_id == 0 && g_use_req_arena && g_req_priv_arena) {
        return alloc_from_req_priv_arena(size);
    }
    if (t_cur_arena != NULL) {
        void *p = arena_alloc_raw(t_cur_arena, size, 32);
        if (p) return p;
    }
    return malloc(size);
}

void *ngx_mt_arena_memalign(size_t alignment, size_t size) {
    if (t_worker_id == 0 && g_use_req_arena && g_req_priv_arena) {
        return alloc_from_req_priv_arena(size);
    }
    if (t_cur_arena != NULL) {
        void *p = arena_alloc_raw(t_cur_arena, size, alignment);
        if (p) return p;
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
                arena_free_raw(t_cur_arena, ptr);
                return np;
            }
        }
    }
    return realloc(ptr, size);
}

void ngx_mt_arena_free(void *ptr) {
    if (!ptr) return;
    uintptr_t p = (uintptr_t)ptr;
    if (g_req_arena_lo && p >= g_req_arena_lo + 4096 && p < g_req_arena_hi) {
        free_in_req_priv_arena(ptr);
        return;
    }
    if (t_cur_arena && p >= t_cur_arena->base + 4096 && p < t_cur_arena->base + t_cur_arena->size) {
        arena_free_raw(t_cur_arena, ptr);
        return;
    }
    if (g_master_shared_arena && p >= g_master_shared_arena->base && p < g_master_shared_arena->base + g_master_shared_arena->size) {
        if (t_worker_id < 0) arena_free_raw(g_master_shared_arena, ptr);
        return;
    }
    if (t_worker_id >= 0) return;
    free(ptr);
}

int ngx_mt_in_worker_arena(void) { return (t_worker_id >= 0); }
static void *ossl_arena_malloc(size_t n, const char *f, int l) { (void)f; (void)l; return ngx_mt_arena_alloc(n); }
static void *ossl_arena_realloc(void *a, size_t n, const char *f, int l) { (void)f; (void)l; return ngx_mt_arena_realloc(a, n); }
static void ossl_arena_free(void *a, const char *f, int l) { (void)f; (void)l; ngx_mt_arena_free(a); }

/* ============================================================================
 * Pure 4 KiB-Page Uniform-L3 MMP Builder + SMP PD-ID Wrap Flush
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

static void mmp_populate_base_domain(mmp_domain_t *dom, uint16_t pdid, int include_req_arena, int pure_4k) {
    (void)mmp_domain_init(dom, &g_mmp_pool, pdid, MMP_PERM_NONE);
    if (pure_4k) {
        (void)mmp_set_perm_4k_only(dom, (const void *)g_code_base, (size_t)g_code_len, MMP_PERM_RWX);
        (void)mmp_set_perm_4k_only(dom, (const void *)g_elf_rw_base, (size_t)g_elf_rw_len, MMP_PERM_RW);
        if (g_brk_end > g_brk_base) {
            (void)mmp_set_perm_4k_only(dom, (const void *)g_brk_base, (size_t)(g_brk_end - g_brk_base), MMP_PERM_RW);
        }
        (void)mmp_set_perm_4k_only(dom, g_meta_region, g_meta_region_sz, MMP_PERM_RW);
        (void)mmp_set_perm_4k_only(dom, g_worker_stacks[0], NGX_MT_STACK_SIZE, MMP_PERM_RW);
        (void)mmp_set_perm_4k_only(dom, (const void *)g_tls_lo, 32768, MMP_PERM_RW);
        (void)mmp_set_perm_4k_only(dom, g_mmp_pool.base_va, g_mmp_pool.size, MMP_PERM_RW);
        if (g_shootdown_pg) (void)mmp_set_perm_4k_only(dom, g_shootdown_pg, 4096, MMP_PERM_RW);
        if (include_req_arena) {
            (void)mmp_set_perm_4k_only(dom, (const void *)g_req_priv_arena->base, g_req_priv_arena->size, MMP_PERM_RW);
        }
    } else {
        (void)mmp_set_perm(dom, (const void *)g_code_base, (size_t)g_code_len, MMP_PERM_RWX);
        (void)mmp_set_perm(dom, (const void *)g_elf_rw_base, (size_t)g_elf_rw_len, MMP_PERM_RW);
        if (g_brk_end > g_brk_base) {
            (void)mmp_set_perm(dom, (const void *)g_brk_base, (size_t)(g_brk_end - g_brk_base), MMP_PERM_RW);
        }
        (void)mmp_set_perm(dom, g_meta_region, g_meta_region_sz, MMP_PERM_RW);
        (void)mmp_set_perm(dom, g_worker_stacks[0], NGX_MT_STACK_SIZE, MMP_PERM_RW);
        (void)mmp_set_perm(dom, (const void *)g_tls_lo, 32768, MMP_PERM_RW);
        (void)mmp_set_perm(dom, g_mmp_pool.base_va, g_mmp_pool.size, MMP_PERM_RW);
        if (g_shootdown_pg) (void)mmp_set_perm(dom, g_shootdown_pg, 4096, MMP_PERM_RW);
        if (include_req_arena) {
            (void)mmp_set_perm(dom, (const void *)g_req_priv_arena->base, g_req_priv_arena->size, MMP_PERM_RW);
        }
    }
}

static inline void mmp_do_wrap_flush(void) {
    uint64_t t0 = u_rdcycle();
    if (g_mmp_smp_flush && g_shootdown_pg != NULL) {
        int prot = g_shootdown_prot ? (PROT_READ | PROT_WRITE) : PROT_READ;
        g_shootdown_prot ^= 1;
        (void)mprotect(g_shootdown_pg, 4096, prot);
        mmp_flush_all();
    } else {
        mmp_flush_all();
    }
    g_iso_wrap_cyc += (u_rdcycle() - t0);
    g_iso_wraps++;
}

/* ============================================================================
 * Per-Request Compartment Enter / Exit (Around Each Real In-Memory HTTP Req)
 * ============================================================================ */

static void iso_enter_request(void) {
    g_req_obj_cnt = 0;
    g_large_cnt   = 0;
    g_wss_req_live = 0;
    g_wss_req_peak = 0;
    g_req_compartment_active = 1;

    uint64_t t0 = u_rdcycle();
    if (g_iso_mode == ISO_SEG_UMODE || g_iso_mode == ISO_SEG_SMODE) {
        /* Dynamic slots g_seg_dyn_base..7 are already cleared at trial init & on every iso_exit_request() */
    } else if (g_iso_mode == ISO_MPK_STATIC || g_iso_mode == ISO_MPK_DYNAMIC) {
        wrpkru(g_mpk_req_pkru);
    } else if (g_iso_mode == ISO_MMP_REUSE) {
        g_mmp_cur_req_pdid = g_mmp_req_dom.pdid;
        g_mmp_cur_req_pa   = g_mmp_req_dom.l0_pa;
        g_mmp_cur_req_dom  = &g_mmp_req_dom;
        mmp_switch_raw(g_mmp_cur_req_pdid, g_mmp_cur_req_pa);
    } else if (g_iso_mode == ISO_MMP_NOBUILD) {
        g_mmp_cur_req_pdid = (uint16_t)g_mmp_next_pdid;
        g_mmp_cur_req_pa   = g_mmp_req_dom.l0_pa;
        g_mmp_cur_req_dom  = &g_mmp_req_dom;
        mmp_switch_raw(g_mmp_cur_req_pdid, g_mmp_cur_req_pa);
    } else if (g_iso_mode == ISO_MMP_FRESH) {
        /* Build brand-new 4-level compressed permissions table for this short-lived request PD! */
        uint16_t pd = (uint16_t)g_mmp_next_pdid;
        mmp_switch(&g_mmp_alloc_dom);
        g_mmp_pool.used = g_mmp_scratch_off;
        mmp_populate_base_domain(&g_mmp_fresh_dom, pd, 0, 0);
        g_mmp_cur_req_pdid = pd;
        g_mmp_cur_req_pa   = g_mmp_fresh_dom.l0_pa;
        g_mmp_cur_req_dom  = &g_mmp_fresh_dom;
        mmp_switch_raw(g_mmp_cur_req_pdid, g_mmp_cur_req_pa);
    }
    g_iso_grant_cyc += (u_rdcycle() - t0);
}

static void iso_exit_request(void) {
    g_req_compartment_active = 0;

    uint64_t t0 = u_rdcycle();
    if (g_iso_mode == ISO_SEG_UMODE) {
        seg_user_set_en(0);
        unsigned used_dyn = (unsigned)g_req_obj_cnt;
        unsigned lim = (g_seg_dyn_base + used_dyn <= 8U) ? (g_seg_dyn_base + used_dyn) : 8U;
        for (unsigned s = g_seg_dyn_base; s < lim; s++) seg_user_set_slot(s, 0, 0, 0);
        seg_user_set_en(1);
    } else if (g_iso_mode == ISO_SEG_SMODE) {
        unsigned used_dyn = (unsigned)g_req_obj_cnt;
        unsigned lim = (g_seg_dyn_base + used_dyn <= 8U) ? (g_seg_dyn_base + used_dyn) : 8U;
        for (unsigned s = g_seg_dyn_base; s < lim; s++) (void)seg_sys_set_slot(s, 0, 0, 0);
    } else if (g_iso_mode == ISO_MPK_STATIC) {
        wrpkru(g_mpk_worker_pkru);
    } else if (g_iso_mode == ISO_MPK_DYNAMIC) {
        wrpkru(g_mpk_worker_pkru);
        for (int i = 0; i < g_req_obj_cnt; i++) {
            (void)mpk_pkey_mprotect((void *)g_req_objs[i].ptr, g_req_objs[i].page_len,
                                    PROT_READ | PROT_WRITE, g_mpk_priv_key);
            g_mpk_mprotect_cnt++;
        }
    } else if (g_iso_mode == ISO_MMP_REUSE) {
        mmp_switch(&g_mmp_worker_dom);
        for (int i = 0; i < g_req_obj_cnt; i++) {
            (void)mmp_set_perm(&g_mmp_req_dom, (const void *)g_req_objs[i].ptr,
                               g_req_objs[i].size, MMP_PERM_NONE);
        }
        mmp_flush_pdid(g_mmp_req_dom.pdid);
    } else if (g_iso_mode == ISO_MMP_NOBUILD) {
        mmp_switch(&g_mmp_worker_dom);
        for (int i = 0; i < g_req_obj_cnt; i++) {
            (void)mmp_set_perm(&g_mmp_req_dom, (const void *)g_req_objs[i].ptr,
                               g_req_objs[i].size, MMP_PERM_NONE);
        }
        g_iso_revoke_cyc += (u_rdcycle() - t0);
        g_mmp_next_pdid += (uint64_t)g_mmp_pdid_step;
        if (g_mmp_next_pdid >= 32ULL + (uint64_t)g_mmp_pdid_max) {
            g_mmp_next_pdid = 32ULL + ((g_mmp_next_pdid - 32ULL) % (uint64_t)g_mmp_pdid_max);
            mmp_do_wrap_flush();
        }
        g_req_obj_cnt = 0;
        return;
    } else if (g_iso_mode == ISO_MMP_FRESH) {
        mmp_switch(&g_mmp_worker_dom);
        g_iso_revoke_cyc += (u_rdcycle() - t0);
        g_mmp_next_pdid += (uint64_t)g_mmp_pdid_step;
        if (g_mmp_next_pdid >= 32ULL + (uint64_t)g_mmp_pdid_max) {
            g_mmp_next_pdid = 32ULL + ((g_mmp_next_pdid - 32ULL) % (uint64_t)g_mmp_pdid_max);
            mmp_do_wrap_flush();
        }
        g_req_obj_cnt = 0;
        return;
    }
    g_iso_revoke_cyc += (u_rdcycle() - t0);
    g_req_obj_cnt = 0;
}

/* ============================================================================
 * Stack High-Water Mark Sentinel (ISO_STACK_HWM mode only)
 * ============================================================================ */

#define STK_SENT_BYTES 32768U
#define STK_SENT_GUARD 256U
#define STK_SENT_PAT   0xA55AA55AA55AA55AULL
static uintptr_t g_stk_lo = 0, g_stk_top = 0;

static __attribute__((noinline)) void stk_paint(void) {
    uintptr_t sp = 0;
    __asm__ __volatile__("mv %0, sp" : "=r"(sp));
    uintptr_t s_lo = (uintptr_t)g_worker_stacks[0] + 4096ULL;
    uintptr_t top  = (sp - STK_SENT_GUARD) & ~7ULL;
    uintptr_t lo   = (top > s_lo + STK_SENT_BYTES) ? (top - STK_SENT_BYTES) : s_lo;
    if (lo >= top) { g_stk_lo = g_stk_top = 0; return; }
    g_stk_lo = lo; g_stk_top = top;
    volatile uint64_t *p = (volatile uint64_t *)lo;
    size_t n = (size_t)((top - lo) / 8ULL);
    for (size_t i = 0; i < n; i++) p[i] = STK_SENT_PAT;
}

static __attribute__((noinline)) uint32_t stk_scan(void) {
    if (!g_stk_lo || g_stk_top <= g_stk_lo) return 0;
    volatile uint64_t *p = (volatile uint64_t *)g_stk_lo;
    size_t n = (size_t)((g_stk_top - g_stk_lo) / 8ULL);
    size_t first = n;
    for (size_t i = 0; i < n; i++) {
        if (p[i] != STK_SENT_PAT) { first = i; break; }
    }
    return (uint32_t)((n - first) * 8ULL) + STK_SENT_GUARD;
}

/* ============================================================================
 * Nginx Request Hooks (from ngx_http_request_prof.c & ngx_palloc_prof.c)
 * ============================================================================ */

void ngx_req_prof_ev_enter(void) {}
void ngx_req_prof_ev_exit(void) {}
void ngx_req_prof_recv_begin(int h) { (void)h; }
void ngx_req_prof_recv_end(ssize_t n) { (void)n; }
void ngx_req_prof_req_created(void *c, void *r, int h, uint64_t n) { (void)c; (void)r; (void)h; (void)n; }
void ngx_req_prof_conn_init(void *c, int h) { (void)c; (void)h; }
void ngx_req_prof_hs_enter(void *c) { (void)c; }
void ngx_req_prof_hs_exit(void *c, int d) { (void)c; (void)d; }

void ngx_req_prof_palloc_large(void *pool_ptr, void *alloc_ptr, size_t size) {
    if (t_worker_id != 0 || !g_use_req_arena) return;
    if (g_large_cnt < LARGE_REC_MAX) {
        g_large_recs[g_large_cnt].pool  = pool_ptr;
        g_large_recs[g_large_cnt].alloc = alloc_ptr;
        g_large_recs[g_large_cnt].size  = size;
        g_large_cnt++;
    }
}

void ngx_req_prof_req_free_begin(void *r_ptr, void *pool_ptr,
                                 const void *cbuf_start, size_t cbuf_len,
                                 uint64_t sent_bytes) {
    (void)r_ptr; (void)cbuf_start; (void)cbuf_len; (void)sent_bytes;
    if (t_worker_id != 0 || !g_use_req_arena) return;

    ngx_pool_t *pool = (ngx_pool_t *)pool_ptr;
    uint64_t alloc_b = 0, used_b = 0;
    for (ngx_pool_t *p = pool; p != NULL; p = p->d.next) {
        alloc_b += (uint64_t)(p->d.end  - (u_char *)p);
        used_b  += (uint64_t)(p->d.last - (u_char *)p);
    }
    uint64_t large_b = 0;
    for (int i = 0; i < g_large_cnt; i++) {
        if (g_large_recs[i].pool == pool_ptr) large_b += (uint64_t)g_large_recs[i].size;
    }

    uint64_t priv_pages = 0;
    for (int i = 0; i < g_req_obj_cnt; i++) {
        priv_pages += (uint64_t)(g_req_objs[i].page_len >> 12);
    }
    g_wss_rpool_used_sum  += (used_b + large_b);
    g_wss_rpool_alloc_sum += (alloc_b + large_b);
    g_wss_large_b_sum     += large_b;
    g_wss_arena_peak_sum  += g_wss_req_peak;
    g_wss_priv_pages_sum  += priv_pages;
    g_wss_objs_sum        += (uint64_t)g_req_obj_cnt;
}

void ngx_req_prof_req_free_end(void) {
    if (t_worker_id == 0) g_inmem_reqs_done++;
}

int ngx_mt_run_isolated_request(ngx_mt_cipher_fn_t fn,
                                void *ctx, size_t ctx_sz,
                                void *gctx, size_t gctx_sz,
                                void *iv, size_t iv_len,
                                unsigned char *out,
                                const unsigned char *in,
                                size_t len)
{
    (void)ctx_sz; (void)gctx; (void)gctx_sz; (void)iv; (void)iv_len;
    return fn(ctx, out, in, len);
}

/* ============================================================================
 * In-Memory HTTP Transport
 * ============================================================================ */

static ssize_t inmem_recv(ngx_connection_t *c, u_char *buf, size_t size) {
    if (!g_inmem_pkt_pending || !g_inmem_req_ptr || g_inmem_req_len == 0) return NGX_AGAIN;
    size_t n = (g_inmem_req_len < size) ? g_inmem_req_len : size;
    memcpy(buf, g_inmem_req_ptr, n);
    g_inmem_pkt_pending = 0;
    c->read->ready = 0;
    return (ssize_t)n;
}

static ssize_t inmem_send(ngx_connection_t *c, u_char *buf, size_t size) {
    if (size > 0) {
        size_t copy_n = (size < sizeof(g_inmem_sink)) ? size : sizeof(g_inmem_sink);
        memcpy(g_inmem_sink, buf, copy_n);
        g_inmem_checksum += g_inmem_sink[0] + g_inmem_sink[copy_n - 1];
        c->sent += (off_t)size;
        g_inmem_resp_bytes += (uint64_t)size;
    }
    return (ssize_t)size;
}

static ngx_chain_t *inmem_send_chain(ngx_connection_t *c, ngx_chain_t *in, off_t limit) {
    (void)limit;
    for (ngx_chain_t *cl = in; cl != NULL; cl = cl->next) {
        ngx_buf_t *b = cl->buf;
        if (ngx_buf_special(b)) continue;
        if (ngx_buf_in_memory(b)) {
            size_t sz = (size_t)(b->last - b->pos);
            if (sz > 0) {
                size_t copy_n = (sz < sizeof(g_inmem_sink)) ? sz : sizeof(g_inmem_sink);
                memcpy(g_inmem_sink, b->pos, copy_n);
                g_inmem_checksum += g_inmem_sink[0] + g_inmem_sink[copy_n - 1];
                c->sent += (off_t)sz;
                g_inmem_resp_bytes += (uint64_t)sz;
                b->pos = b->last;
            }
        } else if (b->in_file) {
            off_t sz = b->file_last - b->file_pos;
            if (sz > 0) {
                c->sent += sz;
                g_inmem_resp_bytes += (uint64_t)sz;
                b->file_pos = b->file_last;
            }
        }
    }
    return NULL;
}

static ngx_connection_t *create_inmem_http_conn(ngx_cycle_t *wcycle, int *out_sv) {
    ngx_listening_t *ls = (ngx_listening_t *)wcycle->listening.elts;
    if (!ls || wcycle->listening.nelts == 0) return NULL;
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, out_sv) != 0) return NULL;
    ngx_connection_t *c = ngx_get_connection((ngx_socket_t)out_sv[0], wcycle->log);
    if (!c) return NULL;

    c->type = SOCK_STREAM;
    c->pool = ngx_create_pool(ls->pool_size, wcycle->log);
    struct sockaddr_in *sin = ngx_pcalloc(c->pool, sizeof(struct sockaddr_in));
    sin->sin_family = AF_INET;
    sin->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin->sin_port = htons(54321);
    c->sockaddr = (struct sockaddr *)sin;
    c->socklen = sizeof(struct sockaddr_in);

    ngx_log_t *log = ngx_palloc(c->pool, sizeof(ngx_log_t));
    *log = ls->log;
    c->log = log;
    c->pool->log = log;
    c->listening = ls;
    c->local_sockaddr = ls->sockaddr;
    c->local_socklen = ls->socklen;
    c->tcp_nodelay = NGX_TCP_NODELAY_DISABLED;
    c->tcp_nopush  = NGX_TCP_NOPUSH_DISABLED;

    c->recv = inmem_recv;
    c->send = inmem_send;
    c->recv_chain = ngx_recv_chain;
    c->send_chain = inmem_send_chain;
    c->read->log = log;
    c->write->log = log;
    c->write->ready = 1;
    c->number = 1;
    c->start_time = ngx_current_msec;
    c->addr_text.data = (u_char *)"127.0.0.1";
    c->addr_text.len = 9;

    ls->handler(c);
    c->recv = inmem_recv;
    c->send = inmem_send;
    c->send_chain = inmem_send_chain;
    return c;
}

/* ============================================================================
 * Hardware Security Self-Test (Verifies Cross-Request Isolation on ALL 3 Archs)
 * ============================================================================ */

static void sec_fault_handler(int sig) {
    t_sec_caught_sig = sig;
    siglongjmp(t_sec_jmp, 1);
}

static void seg_install_static_slots(void) {
    (void)seg_sys_set_enable(0);
    (void)seg_sys_clear_all();
    (void)seg_sys_set_slot(0, (uint64_t)g_code_base, (uint64_t)g_code_len, SEG_PERM_RX | SEG_PERM_L);
    (void)seg_sys_set_slot(1, (uint64_t)(uintptr_t)g_worker_stacks[0], NGX_MT_STACK_SIZE, SEG_PERM_RW | SEG_PERM_L);
    (void)seg_sys_set_slot(2, (uint64_t)g_elf_rw_base, (uint64_t)g_elf_rw_len, SEG_PERM_RW | SEG_PERM_L);
    (void)seg_sys_set_slot(3, (uint64_t)(uintptr_t)g_meta_region, (uint64_t)g_meta_region_sz, SEG_PERM_RW | SEG_PERM_L);
    uintptr_t s_lo = (uintptr_t)g_worker_stacks[0];
    if (g_tp_val < s_lo + 4096ULL || g_tp_val >= s_lo + NGX_MT_STACK_SIZE) {
        (void)seg_sys_set_slot(4, (uint64_t)g_tls_lo, 32768ULL, SEG_PERM_RW | SEG_PERM_L);
        g_seg_dyn_base = 5;
    } else {
        g_seg_dyn_base = 4;
    }
}

static int run_arch_sectest(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = sec_fault_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_NODEFER;
    sigaction(SIGBUS, &sa, NULL);
    sigaction(SIGSEGV, &sa, NULL);

    volatile uint64_t *victim = (volatile uint64_t *)g_req_victim_page;
    int pass = 0;

    if (g_arch == ARCH_V2) {
        seg_install_static_slots();
        (void)seg_sys_set_enable(SEG_CTL_EN | SEG_CTL_TBL_EN | SEG_CTL_USER_CFG);

        struct seg_stats sb, sa_st;
        seg_sys_get_stats(&sb);
        t_sec_caught_sig = 0;
        if (sigsetjmp(t_sec_jmp, 1) == 0) {
            volatile uint64_t x = *victim;
            (void)x;
        } else if (t_sec_caught_sig == SIGBUS || t_sec_caught_sig == SIGSEGV) {
            seg_sys_get_stats(&sa_st);
            if (sa_st.fault > sb.fault) pass = 1;
        }
        (void)seg_sys_set_enable(0);
    } else if (g_arch == ARCH_MPK) {
        wrpkru(g_mpk_req_pkru);
        t_sec_caught_sig = 0;
        if (sigsetjmp(t_sec_jmp, 1) == 0) {
            volatile uint64_t x = *victim;
            (void)x;
        } else if (t_sec_caught_sig == SIGSEGV) {
            pass = 1;
        }
        wrpkru(0);
    } else if (g_arch == ARCH_MMP) {
        (void)mmp_set_ctl(MMP_CTL_USER_CFG);
        mmp_flush_all();
        mmp_switch(&g_mmp_req_dom);
        (void)mmp_set_ctl(MMP_CTL_EN | MMP_CTL_EXEC_EN | MMP_CTL_USER_CFG);
        mmp_stats_t sb, sa_st;
        mmp_read_stats_fast(&sb);
        t_sec_caught_sig = 0;
        if (sigsetjmp(t_sec_jmp, 1) == 0) {
            volatile uint64_t x = *victim;
            (void)x;
        } else if (t_sec_caught_sig == SIGBUS || t_sec_caught_sig == SIGSEGV) {
            mmp_read_stats_fast(&sa_st);
            if (sa_st.fault > sb.fault) pass = 1;
        }
        (void)mmp_set_ctl(0);
    }
    return pass;
}

/* ============================================================================
 * Trial Runner (N real in-memory HTTP requests per (mode, payload))
 * ============================================================================ */

static int run_one_trial(char *out, size_t cap, int pos,
                         ngx_connection_t *c,
                         const char *mode_lbl,
                         int iso_mode,
                         int payload_kb,
                         uint32_t n_reqs,
                         uint64_t mmp_ctl_bits,
                         uint32_t mmp_pmax,
                         uint32_t mmp_step,
                         int mmp_smp_flush)
{
    char req_pkt[128];
    snprintf(req_pkt, sizeof(req_pkt),
             "GET /%dkb.bin HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n",
             payload_kb);
    g_inmem_req_ptr = req_pkt;
    g_inmem_req_len = strlen(req_pkt);

    /* Ensure clean un-isolated warmup first (populates open_file_cache in g_worker_meta_arena!) */
    g_iso_mode = ISO_NONE;
    g_use_req_arena = 0;
    if (g_arch == ARCH_V2) (void)seg_sys_set_enable(0);
    else if (g_arch == ARCH_MPK) wrpkru(0);
    else if (g_arch == ARCH_MMP) (void)mmp_set_ctl(0);

    for (int w = 0; w < 16; w++) {
        g_inmem_pkt_pending = 1;
        c->read->ready = 1;
        c->read->handler(c->read);
    }

    /* Configure target hardware isolation backend */
    g_iso_mode      = iso_mode;
    g_mmp_ctl_bits  = mmp_ctl_bits;
    g_mmp_pdid_max  = mmp_pmax;
    g_mmp_pdid_step = mmp_step;
    g_mmp_smp_flush = mmp_smp_flush;
    g_mmp_next_pdid = 32;

    if (iso_mode == ISO_SEG_UMODE || iso_mode == ISO_SEG_SMODE) {
        seg_install_static_slots();
        uint64_t ctl = SEG_CTL_EN | SEG_CTL_TBL_EN | ((iso_mode == ISO_SEG_UMODE) ? SEG_CTL_USER_CFG : 0ULL);
        (void)seg_sys_set_enable(ctl);
    } else if (iso_mode == ISO_MPK_STATIC) {
        /* Pre-tag entire req arena to pkey_req for MPK-Static (wrpkru-only lower bound) */
        (void)mpk_pkey_mprotect((void *)g_req_priv_arena->base, g_req_priv_arena->size,
                                PROT_READ | PROT_WRITE, g_mpk_req_key);
        wrpkru(g_mpk_worker_pkru);
    } else if (iso_mode == ISO_MPK_DYNAMIC) {
        /* Lock entire req arena to pkey_priv; per-request objects re-tagged dynamically to pkey_req! */
        (void)mpk_pkey_mprotect((void *)g_req_priv_arena->base, g_req_priv_arena->size,
                                PROT_READ | PROT_WRITE, g_mpk_priv_key);
        wrpkru(g_mpk_worker_pkru);
    } else if (iso_mode == ISO_MMP_4K_DATA || iso_mode == ISO_MMP_4K_CD) {
        (void)mmp_set_ctl(MMP_CTL_USER_CFG);
        mmp_flush_all();
        mmp_switch(&g_mmp_4k_dom);
        (void)mmp_set_ctl(mmp_ctl_bits);
    } else if (iso_mode == ISO_MMP_REUSE || iso_mode == ISO_MMP_NOBUILD || iso_mode == ISO_MMP_FRESH) {
        (void)mmp_set_ctl(MMP_CTL_USER_CFG);
        mmp_flush_all();
        mmp_switch(&g_mmp_worker_dom);
        (void)mmp_set_ctl(mmp_ctl_bits);
    }

    /* Warmup 16 isolated requests so free-lists in g_req_priv_arena are steady-state */
    g_use_req_arena = 1;
    for (int w = 0; w < 16; w++) {
        iso_enter_request();
        g_inmem_pkt_pending = 1;
        c->read->ready = 1;
        c->read->handler(c->read);
        iso_exit_request();
    }

    /* Reset per-trial counters */
    g_inmem_reqs_done     = 0;
    g_inmem_resp_bytes    = 0;
    g_wss_rpool_used_sum  = 0;
    g_wss_rpool_alloc_sum = 0;
    g_wss_large_b_sum     = 0;
    g_wss_arena_peak_sum  = 0;
    g_wss_priv_pages_sum  = 0;
    g_wss_objs_sum        = 0;
    g_wss_stack_hwm_max   = 0;
    g_iso_grant_cyc       = 0;
    g_iso_revoke_cyc      = 0;
    g_iso_wrap_cyc        = 0;
    g_iso_wraps           = 0;
    g_mpk_mprotect_cnt    = 0;
    g_mmp_next_pdid       = 32;

    struct seg_stats seg0, seg1;
    memset(&seg0, 0, sizeof(seg0)); memset(&seg1, 0, sizeof(seg1));
    uint64_t upkru0 = 0, upkru1 = 0;
    mmp_stats_t mmp0, mmp1;
    memset(&mmp0, 0, sizeof(mmp0)); memset(&mmp1, 0, sizeof(mmp1));

    if (iso_mode == ISO_SEG_UMODE || iso_mode == ISO_SEG_SMODE) {
        seg_sys_get_stats(&seg0);
    } else if (iso_mode == ISO_MPK_STATIC || iso_mode == ISO_MPK_DYNAMIC) {
        upkru0 = mpk_get_wr_cnt();
    } else if (iso_mode >= ISO_MMP_4K_DATA) {
        mmp_read_stats_fast(&mmp0);
    }

    uint64_t t0 = u_rdcycle();
    for (uint32_t i = 0; i < n_reqs; i++) {
        if (iso_mode == ISO_STACK_HWM) stk_paint();
        if (iso_mode == ISO_MMP_4K_DATA || iso_mode == ISO_MMP_4K_CD) {
            mmp_flush_all();
        }
        iso_enter_request();
        g_inmem_pkt_pending = 1;
        c->read->ready = 1;
        c->read->handler(c->read);
        iso_exit_request();
        if (iso_mode == ISO_STACK_HWM) {
            uint32_t d = stk_scan();
            if (d > g_wss_stack_hwm_max) g_wss_stack_hwm_max = d;
        }
    }
    uint64_t tot_cyc = u_rdcycle() - t0;

    uint64_t hw_hit = 0, hw_miss = 0, hw_walk = 0, hw_flsh = 0, hw_sw = 0, hw_fault = 0;
    if (iso_mode == ISO_SEG_UMODE || iso_mode == ISO_SEG_SMODE) {
        seg_sys_get_stats(&seg1);
        hw_hit   = seg1.hit - seg0.hit;
        hw_miss  = seg1.miss - seg0.miss;
        hw_fault = seg1.fault - seg0.fault;
        (void)seg_sys_set_enable(0);
    } else if (iso_mode == ISO_MPK_STATIC || iso_mode == ISO_MPK_DYNAMIC) {
        upkru1 = mpk_get_wr_cnt();
        hw_sw  = upkru1 - upkru0;
        wrpkru(0);
        if (iso_mode == ISO_MPK_STATIC) {
            (void)mpk_pkey_mprotect((void *)g_req_priv_arena->base, g_req_priv_arena->size,
                                    PROT_READ | PROT_WRITE, g_mpk_priv_key);
        }
    } else if (iso_mode >= ISO_MMP_4K_DATA) {
        mmp_read_stats_fast(&mmp1);
        hw_hit   = mmp1.hit - mmp0.hit;
        hw_miss  = mmp1.miss - mmp0.miss;
        hw_walk  = mmp1.walk_loads - mmp0.walk_loads;
        hw_flsh  = mmp1.plb_flush - mmp0.plb_flush;
        hw_sw    = mmp1.dom_switch - mmp0.dom_switch;
        hw_fault = mmp1.fault - mmp0.fault;
        (void)mmp_set_ctl(0);
    }

    g_use_req_arena = 0;
    g_iso_mode = ISO_NONE;

    uint32_t n = g_inmem_reqs_done ? (uint32_t)g_inmem_reqs_done : 1;
    double us_req    = (double)tot_cyc / (double)n / 1000.0;
    double grant_us  = (double)g_iso_grant_cyc / (double)n / 1000.0;
    double revoke_us = (double)g_iso_revoke_cyc / (double)n / 1000.0;
    double wrap_us   = (double)g_iso_wrap_cyc / (double)n / 1000.0;
    double rps       = (us_req > 0.0) ? (1e6 / us_req) : 0.0;

    return pos + snprintf(out + pos, cap - (size_t)pos,
        "TRIAL arch=%d mode=%s kb=%d n=%u tot_cyc=%llu resp_b=%llu us_req=%.3f rps=%.1f "
        "grant_us=%.3f revoke_us=%.3f wrap_us=%.3f wraps=%llu pmax=%u step=%u "
        "rused=%.0f ralloc=%.0f large_b=%.0f apeak=%.0f ppages=%.1f objs=%.1f stk=%u "
        "mprot=%llu hit=%llu miss=%llu miss_req=%.2f walk_req=%.2f flsh=%llu sw=%llu fault=%llu\n",
        g_arch, mode_lbl, payload_kb, n, (unsigned long long)tot_cyc,
        (unsigned long long)g_inmem_resp_bytes,
        us_req, rps, grant_us, revoke_us, wrap_us,
        (unsigned long long)g_iso_wraps, mmp_pmax, mmp_step,
        (double)g_wss_rpool_used_sum / (double)n,
        (double)g_wss_rpool_alloc_sum / (double)n,
        (double)g_wss_large_b_sum / (double)n,
        (double)g_wss_arena_peak_sum / (double)n,
        (double)g_wss_priv_pages_sum / (double)n,
        (double)g_wss_objs_sum / (double)n,
        g_wss_stack_hwm_max,
        (unsigned long long)g_mpk_mprotect_cnt,
        (unsigned long long)hw_hit, (unsigned long long)hw_miss,
        (double)hw_miss / (double)n, (double)hw_walk / (double)n,
        (unsigned long long)hw_flsh, (unsigned long long)hw_sw,
        (unsigned long long)hw_fault);
}

static void run_arch_suite(ngx_cycle_t *wcycle) {
    int sv[2] = {-1, -1};
    ngx_connection_t *c = create_inmem_http_conn(wcycle, sv);
    if (!c) return;

    static char out[65536];
    int pos = 0;
    const char *arch_name = (g_arch == ARCH_V2) ? "AtroposV2" : ((g_arch == ARCH_MPK) ? "AtroposMPK" : "AstroposMMP");
    int sec_ok = run_arch_sectest();
    pos += snprintf(out + pos, sizeof(out) - (size_t)pos,
        "META arch=%s sectest=%s elf_rx=%lu elf_rw=%lu brk=%lu victim=0x%lx req_arena=0x%lx\n",
        arch_name, sec_ok ? "PASS" : "FAIL",
        (unsigned long)g_elf_rx_len, (unsigned long)g_elf_rw_len,
        (unsigned long)(g_brk_end > g_brk_base ? g_brk_end - g_brk_base : 0),
        (unsigned long)(uintptr_t)g_req_victim_page,
        (unsigned long)g_req_priv_arena->base);

    const int sizes[] = {0, 1, 4, 16, 64, 128};
    const int ns = 6;

    /* Balanced N: 512 for 0..16KB (super precise, <2s/trial), 128 for 64KB, 64 for 128KB */
    for (int i = 0; i < ns; i++) {
        int kb = sizes[i];
        uint32_t n_fast = (kb <= 16) ? 512U : ((kb == 64) ? 128U : 64U);
        pos = run_one_trial(out, sizeof(out), pos, c, "BASELINE_OFF", ISO_NONE, kb, n_fast, 0, 0, 0, 0);
    }

    if (g_arch == ARCH_V2) {
        for (int i = 0; i < ns; i++) {
            int kb = sizes[i];
            uint32_t n = (kb <= 16) ? 512U : ((kb == 64) ? 128U : 64U);
            pos = run_one_trial(out, sizeof(out), pos, c, "SEG_UMODE", ISO_SEG_UMODE, kb, n, 0, 0, 0, 0);
            pos = run_one_trial(out, sizeof(out), pos, c, "SEG_SMODE", ISO_SEG_SMODE, kb, n, 0, 0, 0, 0);
        }
    } else if (g_arch == ARCH_MPK) {
        for (int i = 0; i < ns; i++) {
            int kb = sizes[i];
            uint32_t n  = (kb <= 16) ? 512U : ((kb == 64) ? 128U : 64U);
            uint32_t nd = (kb <= 16) ? 256U : ((kb == 64) ? 128U : 64U);
            pos = run_one_trial(out, sizeof(out), pos, c, "MPK_STATIC",  ISO_MPK_STATIC,  kb, n,  0, 0, 0, 0);
            pos = run_one_trial(out, sizeof(out), pos, c, "MPK_DYNAMIC", ISO_MPK_DYNAMIC, kb, nd, 0, 0, 0, 0);
        }
    } else if (g_arch == ARCH_MMP) {
        /* Part 1 extra WSS metrics: Stack HWM + 4 KiB Data & Code+Data PLB footprint */
        uint64_t ctl_d  = MMP_CTL_EN | MMP_CTL_USER_CFG;
        uint64_t ctl_cd = MMP_CTL_EN | MMP_CTL_EXEC_EN | MMP_CTL_USER_CFG;
        for (int i = 0; i < ns; i++) {
            int kb = sizes[i];
            uint32_t nw = (kb <= 16) ? 64U : 32U;
            pos = run_one_trial(out, sizeof(out), pos, c, "WSS_STACK_HWM", ISO_STACK_HWM,   kb, 32, 0,      0, 0, 0);
            pos = run_one_trial(out, sizeof(out), pos, c, "WSS_4K_DATA",   ISO_MMP_4K_DATA, kb, nw, ctl_d,  0, 0, 0);
            pos = run_one_trial(out, sizeof(out), pos, c, "WSS_4K_CD",     ISO_MMP_4K_CD,   kb, nw, ctl_cd, 0, 0, 0);
        }

        /* Part 2 MMP Isolation across all 6 sizes (with realistic Code+Data enforcement + PDID consumption!) */
        for (int i = 0; i < ns; i++) {
            int kb = sizes[i];
            uint32_t n  = (kb <= 16) ? 512U : ((kb == 64) ? 128U : 64U);
            uint32_t nf = (kb <= 16) ? 128U : 64U;
            pos = run_one_trial(out, sizeof(out), pos, c, "MMP_REUSE",          ISO_MMP_REUSE,   kb, n,  ctl_cd, 65500, 0,  0);
            pos = run_one_trial(out, sizeof(out), pos, c, "MMP_PD_NOWRAP",      ISO_MMP_NOBUILD, kb, n,  ctl_cd, 65500, 1,  1);
            pos = run_one_trial(out, sizeof(out), pos, c, "MMP_PD_P256_1C",     ISO_MMP_NOBUILD, kb, n,  ctl_cd, 256,   1,  1);
            pos = run_one_trial(out, sizeof(out), pos, c, "MMP_PD_P256_8C",     ISO_MMP_NOBUILD, kb, n,  ctl_cd, 256,   8,  1);
            pos = run_one_trial(out, sizeof(out), pos, c, "MMP_PD_P256_32C",    ISO_MMP_NOBUILD, kb, n,  ctl_cd, 256,   32, 1);
            pos = run_one_trial(out, sizeof(out), pos, c, "MMP_PD_P1024_32C",   ISO_MMP_NOBUILD, kb, n,  ctl_cd, 1024,  32, 1);
            pos = run_one_trial(out, sizeof(out), pos, c, "MMP_FRESH_P256_8C",  ISO_MMP_FRESH,   kb, nf, ctl_cd, 256,   8,  1);
        }
    }

    int fd = open("/tmp/nginx_http_iso_results.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) { (void)write(fd, out, (size_t)pos); close(fd); }
    (void)write(1, out, (size_t)pos);

    if (sv[0] >= 0) close(sv[0]);
    if (sv[1] >= 0) close(sv[1]);
}

/* ============================================================================
 * Master Init, ELF Discovery & Worker Setup
 * ============================================================================ */

extern char __executable_start[];
extern char _edata[];
extern char _end[];
extern char **environ;

static void detect_arch(void) {
    int fd = open("/tmp/http_iso_arch", O_RDONLY);
    if (fd >= 0) {
        char buf[32];
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n > 0) {
            buf[n] = '\0';
            if (strncmp(buf, "v2", 2) == 0) g_arch = ARCH_V2;
            else if (strncmp(buf, "mpk", 3) == 0) g_arch = ARCH_MPK;
            else g_arch = ARCH_MMP;
        }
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
    detect_arch();
    ngx_mt_mode = NGX_MT_MODE_PTHREAD;
    ngx_mt_sectest = 0;
    discover_elf_segments();
    g_brk_base = (uintptr_t)u_sys_brk(0) & ~4095ULL;

    /* Enable U-mode rdcycle via active architecture's own syscall (NEVER touch other arch CSRs!) */
    if (g_arch == ARCH_V2) {
        seg_sys_reset_stats();
        (void)seg_sys_set_enable(0);
    } else if (g_arch == ARCH_MPK) {
        g_mpk_priv_key = mpk_pkey_alloc(0, 0);
        g_mpk_req_key  = mpk_pkey_alloc(0, 0);
        g_mpk_worker_pkru = MPK_NONE(g_mpk_priv_key) | MPK_NONE(g_mpk_req_key);
        g_mpk_req_pkru    = MPK_NONE(g_mpk_priv_key); /* unlocks pkey_req, keeps other requests' pkey_priv locked! */
    } else if (g_arch == ARCH_MMP) {
        (void)mmp_pool_init(&g_mmp_pool, 3 * 1024 * 1024);
        mmp_reset_stats();
        (void)mmp_set_ctl(0);
    }

    /* Allocate 12 MiB contiguous meta region: [0..4MiB) master shared, [4..12MiB) worker meta */
    g_meta_region = (uint8_t *)mmap(NULL, g_meta_region_sz, PROT_READ | PROT_WRITE,
                                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    g_master_shared_arena = (ngx_mt_arena_t *)g_meta_region;
    arena_init_in_place(g_master_shared_arena, (uintptr_t)g_meta_region, 4U * 1024U * 1024U, -1, 1);

    g_worker_meta_arena = (ngx_mt_arena_t *)(g_meta_region + 4U * 1024U * 1024U);
    arena_init_in_place(g_worker_meta_arena, (uintptr_t)(g_meta_region + 4U * 1024U * 1024U), 8U * 1024U * 1024U, 0, 0);

    /* Allocate 8 MiB isolated per-request private arena */
    uint8_t *req_mem = (uint8_t *)mmap(NULL, 8U * 1024U * 1024U, PROT_READ | PROT_WRITE,
                                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    g_req_priv_arena = (ngx_mt_arena_t *)req_mem;
    g_req_arena_lo   = (uintptr_t)req_mem;
    g_req_arena_hi   = g_req_arena_lo + 8U * 1024U * 1024U;
    arena_init_in_place(g_req_priv_arena, (uintptr_t)req_mem, 8U * 1024U * 1024U, 99, 0);
    /* Allocate a victim page in g_req_priv_arena for hardware SECTEST */
    g_req_victim_page = (uint8_t *)arena_alloc_raw(g_req_priv_arena, 4096, 4096);
    if (g_req_victim_page) *(volatile uint64_t *)g_req_victim_page = 0xDEADBEEFCAFE1234ULL;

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

static void *worker_thread_trampoline(void *raw) {
    worker_start_arg_t *arg = (worker_start_arg_t *)raw;
    int wid = arg->worker_id;
    mmp_pin_cpu0();

    t_worker_id = wid;
    t_cur_arena = g_worker_meta_arena;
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
    g_tp_val = tp_val;
    g_tls_lo = (tp_val - 4096ULL) & ~4095ULL;

    g_shootdown_pg = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_shootdown_pg != MAP_FAILED) *(volatile uint64_t *)g_shootdown_pg = 0x12345678ULL;
    else g_shootdown_pg = NULL;

    /* Pre-touch & tag g_req_priv_arena pages for MPK or build MMP domains */
    if (g_arch == ARCH_MPK) {
        /* Non-destructive pre-fault of first 512 KiB so pkey_mprotect doesn't measure demand faults */
        for (size_t off = 0; off < 512U * 1024U; off += 4096) {
            volatile uint8_t *pg = (volatile uint8_t *)g_req_priv_arena->base + off;
            *pg = *pg;
        }
        (void)mpk_pkey_mprotect((void *)g_req_priv_arena->base, g_req_priv_arena->size,
                                PROT_READ | PROT_WRITE, g_mpk_priv_key);
    } else if (g_arch == ARCH_MMP) {
        mmp_populate_base_domain(&g_mmp_alloc_dom,  5,  1, 0);
        mmp_populate_base_domain(&g_mmp_worker_dom, 10, 0, 0);
        mmp_populate_base_domain(&g_mmp_req_dom,    20, 0, 0);
        mmp_populate_base_domain(&g_mmp_4k_dom,     15, 1, 1);
        g_mmp_scratch_off = (g_mmp_pool.used + 4095ULL) & ~4095ULL;
    }

    __sync_fetch_and_add(&g_mt_workers_ready, 1);
    run_arch_suite(wcycle);
    _exit(0);
}

int ngx_mt_start_worker_threads(ngx_cycle_t *master_cycle, int n_workers, ngx_mt_worker_loop_pt loop_fn) {
    (void)n_workers;
    ngx_mt_num_workers = 1;
    g_mt_workers_ready = 0;
    g_mt_all_workers_launched = 0;
    g_brk_end = ((uintptr_t)u_sys_brk(0) + 65535ULL) & ~4095ULL;

    g_worker_stacks[0] = mmap(NULL, NGX_MT_STACK_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_worker_stacks[0] == MAP_FAILED) return -1;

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
    return 0;
}

void ngx_mt_note_request(void) {}
void ngx_mt_dump_stats(void) {}
void ngx_mt_stop_worker_threads(void) { _exit(0); }
