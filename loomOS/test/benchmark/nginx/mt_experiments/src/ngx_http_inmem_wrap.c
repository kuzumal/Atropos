/*
 * In-Memory Pre-Synthesized HTTP Nginx MMP PD-ID Wrap-Around Analysis
 * (ngx_http_inmem_wrap.c)
 *
 * Feeds pre-synthesized HTTP/1.1 Keep-Alive request packets directly into the
 * real Nginx 1.24.0 HTTP engine (zero host tap0/switch0 NIC bridge overhead,
 * zero TCP syscall stall) on VCU118 AstroposMMP @ 1.0 GHz.
 *
 * Isolates PURE MMP PD-ID Wrap-Around Overhead (With Wrap vs Without Wrap):
 *   1. Direct Wrap Flush / 4-Core SMP Cross-Core Shootdown Overhead
 *   2. Indirect Post-Wrap PLB Cold-Refill Overhead (Data-only & Code+Data)
 *   3. End-to-End Nginx HTTP Latency & Throughput (RPS) Degradation
 *
 * Writes machine-readable results to /tmp/nginx_http_wrap_results.txt and exits.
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
#include "mmp.h"

typedef int (*ngx_mt_cipher_fn_t)(void *ctx, unsigned char *out,
                                  const unsigned char *in, size_t len);

static inline uint64_t wr_rdcycle(void) {
    uint64_t c;
    __asm__ __volatile__("rdcycle %0" : "=r"(c));
    return c;
}

static inline uint64_t wr_sys_brk(uint64_t addr) {
    register uint64_t a0 __asm__("a0") = addr;
    register uint64_t a7 __asm__("a7") = 214;
    __asm__ __volatile__("ecall" : "+r"(a0) : "r"(a7) : "memory");
    return a0;
}

/* ============================================================================
 * Per-Worker Arena Allocator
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

static uintptr_t g_elf_rx_base = 0, g_elf_rx_len = 0;
static uintptr_t g_elf_rw_base = 0, g_elf_rw_len = 0;
static uintptr_t g_code_base   = 0, g_code_len   = 0;
static uintptr_t g_brk_base    = 0, g_brk_end    = 0;
static uintptr_t g_shm_base    = 0;
static size_t    g_shm_len     = 0;

static volatile int g_mt_workers_ready = 0;
static volatile int g_mt_all_workers_launched = 0;

/* MMP Domains (Pure 4 KiB-page L3 uniform mapping so PLB tracks real 4 KiB page WSS) */
static mmp_pool_t   g_mmp_pool;
static mmp_domain_t g_worker_dom; /* PDID = 10: long-lived Nginx Worker domain */
static mmp_domain_t g_req_dom;    /* Template domain for per-request fresh PD-IDs */
static void        *g_shootdown_pg = NULL;
static int          g_shootdown_prot = 0;

/* In-Memory Pre-Synthesized HTTP Packet Transport State */
static const char *g_inmem_req_ptr = NULL;
static size_t      g_inmem_req_len = 0;
static int         g_inmem_pkt_pending = 0;
static uint64_t    g_inmem_resp_bytes = 0;
static uint64_t    g_inmem_reqs_done = 0;
static uint8_t     g_inmem_sink[16384];
static volatile uint64_t g_inmem_checksum = 0;

/* Active Experiment Controls (per-request MMP switching & PD-ID wrap-around) */
static int      g_exp_per_req_pd  = 0; /* 0 = stay in warm Worker PD(10); 1 = switch to fresh req PD-ID */
static uint32_t g_exp_pdid_max    = 65500;
static uint32_t g_exp_pdid_step   = 1; /* global PD-IDs consumed per request (1=1c, 8=8c, 32=32c) */
static uint32_t g_exp_wrap_every  = 0; /* for warm-victim mode: wrap every W requests (0 = no wrap) */
static int      g_exp_smp_flush   = 0; /* 0 = local mmp_flush_all(); 1 = 4-core mprotect IPI + mmp_flush_all() */

static uint64_t g_next_pdid       = 32;
static uint64_t g_cur_req_idx     = 0;
static uint64_t g_exp_wraps       = 0;
static uint64_t g_exp_wrap_cyc    = 0;
static uint64_t g_exp_sw_cyc      = 0;

/* ============================================================================
 * Arena Allocator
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
 * Pure 4 KiB Uniform-L3 MMP Helper (Every 4 KiB page = 1 PLB entry)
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

static inline void do_pdid_wrap_flush(void) {
    uint64_t t0 = wr_rdcycle();
    if (g_exp_smp_flush && g_shootdown_pg != NULL) {
        /* Real 4-core OS cross-core IPI shootdown (mprotect -> SBI RFENCE) + local PLB flush */
        int prot = g_shootdown_prot ? (PROT_READ | PROT_WRITE) : PROT_READ;
        g_shootdown_prot ^= 1;
        (void)mprotect(g_shootdown_pg, 4096, prot);
        mmp_flush_all();
    } else {
        mmp_flush_all();
    }
    g_exp_wrap_cyc += (wr_rdcycle() - t0);
    g_exp_wraps++;
}

/* ============================================================================
 * Per-Request Hooks Called by Real Nginx 1.24.0 (ngx_http_request_prof.c)
 * ============================================================================ */

void ngx_req_prof_ev_enter(void) {}
void ngx_req_prof_ev_exit(void) {}
void ngx_req_prof_recv_begin(int is_https) { (void)is_https; }
void ngx_req_prof_recv_end(ssize_t n) { (void)n; }
void ngx_req_prof_palloc_large(void *p, void *a, size_t s) { (void)p; (void)a; (void)s; }
void ngx_req_prof_conn_init(void *c, int h) { (void)c; (void)h; }
void ngx_req_prof_hs_enter(void *c) { (void)c; }
void ngx_req_prof_hs_exit(void *c, int d) { (void)c; (void)d; }

void ngx_req_prof_req_created(void *c_ptr, void *r_ptr, int is_https, uint64_t conn_req_num) {
    (void)c_ptr; (void)r_ptr; (void)is_https; (void)conn_req_num;
    if (t_worker_id != 0) return;

    if (g_exp_per_req_pd) {
        /* Switch into a fresh monotonic per-request PD-ID (template table -> 0 table build!) */
        uint16_t pd = (uint16_t)g_next_pdid;
        uint64_t t0 = wr_rdcycle();
        mmp_switch_raw(pd, g_req_dom.l0_pa);
        g_exp_sw_cyc += (wr_rdcycle() - t0);
    }
}

void ngx_req_prof_req_free_begin(void *r, void *p, const void *cb, size_t cl, uint64_t sb) {
    (void)r; (void)p; (void)cb; (void)cl; (void)sb;
}

void ngx_req_prof_req_free_end(void) {
    if (t_worker_id != 0) return;
    g_inmem_reqs_done++;
    g_cur_req_idx++;

    if (g_exp_per_req_pd) {
        /* Return to persistent Nginx Worker PD (10) */
        uint64_t t0 = wr_rdcycle();
        mmp_switch_raw(g_worker_dom.pdid, g_worker_dom.l0_pa);
        g_exp_sw_cyc += (wr_rdcycle() - t0);

        /* Advance global PD-ID counter by pdid_step (1=single-core, 8=8-core, 32=32-core) */
        g_next_pdid += (uint64_t)g_exp_pdid_step;
        if (g_next_pdid >= 32ULL + (uint64_t)g_exp_pdid_max) {
            g_next_pdid = 32ULL + ((g_next_pdid - 32ULL) % (uint64_t)g_exp_pdid_max);
            do_pdid_wrap_flush();
        }
    } else if (g_exp_wrap_every > 0) {
        /* Warm persistent Worker PD victim mode: wrap flush every W requests */
        if ((g_cur_req_idx % (uint64_t)g_exp_wrap_every) == 0ULL) {
            do_pdid_wrap_flush();
        }
    }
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
 * In-Memory Pre-Synthesized HTTP Transport (Hooks c->recv & c->send_chain)
 * ============================================================================ */

static ssize_t inmem_recv(ngx_connection_t *c, u_char *buf, size_t size) {
    (void)c;
    if (!g_inmem_pkt_pending || !g_inmem_req_ptr || g_inmem_req_len == 0) {
        return NGX_AGAIN;
    }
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
    /* Pick the HTTP :8080 listening socket (first listening entry in nginx_inmem.conf) */
    ngx_listening_t *ls = (ngx_listening_t *)wcycle->listening.elts;
    if (!ls || wcycle->listening.nelts == 0) return NULL;

    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, out_sv) != 0) {
        return NULL;
    }

    ngx_connection_t *c = ngx_get_connection((ngx_socket_t)out_sv[0], wcycle->log);
    if (!c) return NULL;

    c->type = SOCK_STREAM;
    c->pool = ngx_create_pool(ls->pool_size, wcycle->log);
    if (!c->pool) return NULL;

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
    c->tcp_nopush = NGX_TCP_NOPUSH_DISABLED;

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

    /* Run standard Nginx HTTP connection initialization! */
    ls->handler(c);
    /* Re-ensure our in-memory transport functions remain attached */
    c->recv = inmem_recv;
    c->send = inmem_send;
    c->send_chain = inmem_send_chain;
    return c;
}

/* ============================================================================
 * Run One Controlled In-Memory Nginx HTTP Trial (N real HTTP requests!)
 * ============================================================================ */

typedef struct {
    uint32_t n_reqs;
    uint64_t resp_bytes;
    uint64_t tot_cyc;
    uint64_t wrap_cyc;
    uint64_t sw_cyc;
    uint64_t wraps;
    uint64_t hw_hit;
    uint64_t hw_miss;
    uint64_t walk_loads;
    uint64_t dom_switch;
    uint64_t plb_flush;
    uint64_t hw_fault;
} trial_res_t;

static void run_http_trial(ngx_connection_t *c,
                           const char *req_pkt,
                           uint32_t n_reqs,
                           uint64_t mmp_ctl_bits,
                           int per_req_pd,
                           uint32_t pdid_max,
                           uint32_t pdid_step,
                           uint32_t wrap_every,
                           int smp_flush,
                           trial_res_t *res)
{
    g_inmem_req_ptr = req_pkt;
    g_inmem_req_len = strlen(req_pkt);

    /* Configure MMP control register (OFF / Data-only / Code+Data) */
    (void)mmp_set_ctl(MMP_CTL_USER_CFG);
    mmp_flush_all();
    mmp_switch(&g_worker_dom);
    if (mmp_ctl_bits != 0) {
        (void)mmp_set_ctl(mmp_ctl_bits);
    } else {
        (void)mmp_set_ctl(0);
    }

    /* Warm up 32 requests so Worker PD, r->pool free-list, and I/D caches are steady-state */
    g_exp_per_req_pd = 0;
    g_exp_wrap_every = 0;
    g_exp_smp_flush  = 0;
    for (int w = 0; w < 32; w++) {
        g_inmem_pkt_pending = 1;
        c->read->ready = 1;
        c->read->handler(c->read);
    }

    /* Arm exact trial configuration */
    g_exp_per_req_pd = per_req_pd;
    g_exp_pdid_max   = pdid_max;
    g_exp_pdid_step  = pdid_step;
    g_exp_wrap_every = wrap_every;
    g_exp_smp_flush  = smp_flush;
    g_next_pdid      = 32;
    g_cur_req_idx    = 0;
    g_exp_wraps      = 0;
    g_exp_wrap_cyc   = 0;
    g_exp_sw_cyc     = 0;
    g_inmem_reqs_done  = 0;
    g_inmem_resp_bytes = 0;

    mmp_stats_t s0, s1;
    memset(&s0, 0, sizeof(s0));
    memset(&s1, 0, sizeof(s1));
    if (mmp_ctl_bits != 0) mmp_read_stats_fast(&s0);

    uint64_t t0 = wr_rdcycle();
    for (uint32_t i = 0; i < n_reqs; i++) {
        g_inmem_pkt_pending = 1;
        c->read->ready = 1;
        c->read->handler(c->read);
    }
    uint64_t tot_cyc = wr_rdcycle() - t0;

    if (mmp_ctl_bits != 0) mmp_read_stats_fast(&s1);

    /* Ensure MMP returns cleanly to Worker PD */
    if (mmp_ctl_bits != 0) {
        mmp_switch(&g_worker_dom);
    }

    res->n_reqs     = (uint32_t)g_inmem_reqs_done;
    res->resp_bytes = g_inmem_resp_bytes;
    res->tot_cyc    = tot_cyc;
    res->wrap_cyc   = g_exp_wrap_cyc;
    res->sw_cyc     = g_exp_sw_cyc;
    res->wraps      = g_exp_wraps;
    res->hw_hit     = s1.hit - s0.hit;
    res->hw_miss    = s1.miss - s0.miss;
    res->walk_loads = s1.walk_loads - s0.walk_loads;
    res->dom_switch = s1.dom_switch - s0.dom_switch;
    res->plb_flush  = s1.plb_flush - s0.plb_flush;
    res->hw_fault   = s1.fault - s0.fault;
}

static int append_trial_line(char *buf, size_t cap, int pos,
                             const char *exp_name, const char *payload,
                             const char *ctl_lbl, int smp, uint32_t p_or_w,
                             uint32_t step, const trial_res_t *r)
{
    uint32_t n = r->n_reqs ? r->n_reqs : 1;
    double us_req    = (double)r->tot_cyc / (double)n / 1000.0;
    double wrap_us   = (double)r->wrap_cyc / (double)n / 1000.0;
    double exec_us   = (double)(r->tot_cyc - r->wrap_cyc) / (double)n / 1000.0;
    double rps       = (r->tot_cyc > 0) ? ((double)n / ((double)r->tot_cyc / 1e9)) : 0.0;
    double miss_req  = (double)r->hw_miss / (double)n;
    double walk_req  = (double)r->walk_loads / (double)n;
    double cyc_wrap  = r->wraps ? ((double)r->wrap_cyc / (double)r->wraps) : 0.0;

    return pos + snprintf(buf + pos, cap - (size_t)pos,
        "TRIAL exp=%s payload=%s ctl=%s smp=%d param=%u step=%u "
        "n=%u resp_b=%llu tot_cyc=%llu us_req=%.3f exec_us=%.3f wrap_us=%.3f "
        "rps=%.1f wraps=%llu cyc_per_wrap=%.1f "
        "hit=%llu miss=%llu miss_req=%.2f walk_req=%.2f flsh=%llu sw=%llu fault=%llu\n",
        exp_name, payload, ctl_lbl, smp, p_or_w, step,
        r->n_reqs, (unsigned long long)r->resp_bytes,
        (unsigned long long)r->tot_cyc, us_req, exec_us, wrap_us,
        rps, (unsigned long long)r->wraps, cyc_wrap,
        (unsigned long long)r->hw_hit, (unsigned long long)r->hw_miss,
        miss_req, walk_req,
        (unsigned long long)r->plb_flush, (unsigned long long)r->dom_switch,
        (unsigned long long)r->hw_fault);
}

static void run_full_wrap_benchmark(ngx_cycle_t *wcycle) {
    int sv[2] = {-1, -1};
    ngx_connection_t *c = create_inmem_http_conn(wcycle, sv);
    if (!c) {
        const char *err = "ERROR: failed to create inmem http conn\n";
        (void)write(2, err, strlen(err));
        return;
    }

    const char *REQ_0K = "GET /0kb.bin HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n";
    const char *REQ_4K = "GET /4kb.bin HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n";

    static char out[65536];
    int pos = 0;
    pos += snprintf(out + pos, sizeof(out) - (size_t)pos,
        "# In-Memory Pre-Synthesized HTTP Nginx MMP PD-ID Wrap-Around Analysis (VCU118 @ 1.0 GHz)\n");

    const uint32_t N_REQS = 2048;
    trial_res_t r;

    /* ------------------------------------------------------------------------
     * Baseline: Pure In-Memory Nginx HTTP (MMP OFF) for 0KB & 4KB
     * ------------------------------------------------------------------------ */
    run_http_trial(c, REQ_0K, N_REQS, 0, 0, 65500, 1, 0, 0, &r);
    pos = append_trial_line(out, sizeof(out), pos, "BASELINE_OFF", "0KB", "OFF", 0, 0, 0, &r);
    run_http_trial(c, REQ_4K, N_REQS, 0, 0, 65500, 1, 0, 0, &r);
    pos = append_trial_line(out, sizeof(out), pos, "BASELINE_OFF", "4KB", "OFF", 0, 0, 0, &r);

    /* ------------------------------------------------------------------------
     * EXP 1: Warm Persistent Nginx Worker (Victim) - No Wrap vs Wrap Every W Reqs
     *   Cleanly isolates: (1) Direct Flush/Shootdown + (2) Post-Wrap Victim PLB Refill!
     *   Tested under BOTH Data-only (CTL_EN) and Code+Data (CTL_EN|EXEC_EN).
     * ------------------------------------------------------------------------ */
    const uint64_t ctls[2] = {
        MMP_CTL_EN | MMP_CTL_USER_CFG,
        MMP_CTL_EN | MMP_CTL_EXEC_EN | MMP_CTL_USER_CFG
    };
    const char *ctl_names[2] = {"DATA", "CODE_DATA"};
    const uint32_t w_list[] = {0, 64, 16, 4, 1};
    const int nw = (int)(sizeof(w_list) / sizeof(w_list[0]));

    for (int ci = 0; ci < 2; ci++) {
        for (int smp = 0; smp <= 1; smp++) {
            for (int wi = 0; wi < nw; wi++) {
                uint32_t w = w_list[wi];
                if (smp == 1 && w == 0) continue; /* No-wrap is identical for smp=0 and smp=1 */
                run_http_trial(c, REQ_0K, N_REQS, ctls[ci], 0, 65500, 1, w, smp, &r);
                pos = append_trial_line(out, sizeof(out), pos, "EXP1_WARM_VICTIM", "0KB", ctl_names[ci], smp, w, 1, &r);
            }
        }
    }
    /* Also 4KB warm victim under Code+Data */
    for (int smp = 0; smp <= 1; smp++) {
        for (int wi = 0; wi < nw; wi++) {
            uint32_t w = w_list[wi];
            if (smp == 1 && w == 0) continue;
            run_http_trial(c, REQ_4K, N_REQS, ctls[1], 0, 65500, 1, w, smp, &r);
            pos = append_trial_line(out, sizeof(out), pos, "EXP1_WARM_VICTIM", "4KB", "CODE_DATA", smp, w, 1, &r);
        }
    }

    /* ------------------------------------------------------------------------
     * EXP 2: Per-Request Fresh PD-ID Nginx (100% Real HTTP Requests)
     *   No Wrap (P=65500, wraps=0) vs With Wrap (P = 1024, 256, 64, 16)
     *   Under step=1 (1-core), step=8 (8-core shared PD-ID), step=32 (32-core shared PD-ID)
     *   and both 1-core local flush & 4-core SMP cross-core shootdown!
     * ------------------------------------------------------------------------ */
    const uint32_t p_list[] = {65500, 1024, 256, 64, 16};
    const int np = (int)(sizeof(p_list) / sizeof(p_list[0]));

    /* 2A: Single-core global PD-ID rate (step=1), DATA vs CODE_DATA, 0KB */
    for (int ci = 0; ci < 2; ci++) {
        for (int smp = 0; smp <= 1; smp++) {
            for (int pi = 0; pi < np; pi++) {
                uint32_t P = p_list[pi];
                if (smp == 1 && P == 65500) continue; /* No-wrap baseline same */
                run_http_trial(c, REQ_0K, N_REQS, ctls[ci], 1, P, 1, 0, smp, &r);
                pos = append_trial_line(out, sizeof(out), pos, "EXP2_PERREQ_1C", "0KB", ctl_names[ci], smp, P, 1, &r);
            }
        }
    }

    /* 2B: Multi-core shared global PD-ID advancement (step=8 [8-core] & step=32 [32-core]), CODE_DATA, 0KB & 4KB */
    const uint32_t steps_mc[] = {8, 32};
    const uint32_t p_mc[]     = {65500, 4096, 1024, 256, 64};
    for (int si = 0; si < 2; si++) {
        uint32_t stp = steps_mc[si];
        /* First measure exact No-Wrap control (wraps=0, set pdid_max=65500 & step=1 -> 2048 < 65500!) */
        for (int pi = 0; pi < 5; pi++) {
            uint32_t P = p_mc[pi];
            /* For 4-core SMP shootdown */
            run_http_trial(c, REQ_0K, N_REQS, ctls[1], 1, P, stp, 0, 1, &r);
            pos = append_trial_line(out, sizeof(out), pos, "EXP2_PERREQ_MC", "0KB", "CODE_DATA", 1, P, stp, &r);
        }
    }

    /* 2C: 4KB HTTP payload (step=1 and step=8, CODE_DATA, 4-core SMP) */
    for (int pi = 0; pi < np; pi++) {
        uint32_t P = p_list[pi];
        run_http_trial(c, REQ_4K, N_REQS, ctls[1], 1, P, 1, 0, 1, &r);
        pos = append_trial_line(out, sizeof(out), pos, "EXP2_PERREQ_1C", "4KB", "CODE_DATA", 1, P, 1, &r);
    }
    for (int pi = 0; pi < 5; pi++) {
        uint32_t P = p_mc[pi];
        run_http_trial(c, REQ_4K, N_REQS, ctls[1], 1, P, 8, 0, 1, &r);
        pos = append_trial_line(out, sizeof(out), pos, "EXP2_PERREQ_MC", "4KB", "CODE_DATA", 1, P, 8, &r);
    }

    (void)mmp_set_ctl(0);
    int fd = open("/tmp/nginx_http_wrap_results.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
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
    ngx_mt_mode = NGX_MT_MODE_PTHREAD;
    ngx_mt_sectest = 0;
    discover_elf_segments();
    g_brk_base = (uintptr_t)wr_sys_brk(0) & ~4095ULL;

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

static void populate_4k_domain(mmp_domain_t *dom, uint16_t pdid, uintptr_t tp_val) {
    (void)mmp_domain_init(dom, &g_mmp_pool, pdid, MMP_PERM_NONE);
    (void)mmp_set_perm_4k_only(dom, (const void *)g_code_base, (size_t)g_code_len, MMP_PERM_RWX);
    (void)mmp_set_perm_4k_only(dom, (const void *)g_elf_rw_base, (size_t)g_elf_rw_len, MMP_PERM_RW);
    if (g_master_shared_arena) {
        (void)mmp_set_perm_4k_only(dom, (const void *)g_master_shared_arena->base, g_master_shared_arena->size, MMP_PERM_RW);
    }
    (void)mmp_set_perm_4k_only(dom, g_worker_stacks[0], NGX_MT_STACK_SIZE, MMP_PERM_RW);
    (void)mmp_set_perm_4k_only(dom, (const void *)g_worker_arenas[0]->base, g_worker_arenas[0]->size, MMP_PERM_RW);
    (void)mmp_set_perm_4k_only(dom, g_mmp_pool.base_va, g_mmp_pool.size, MMP_PERM_RW);
    if (g_shm_base && g_shm_len) (void)mmp_set_perm_4k_only(dom, (const void *)g_shm_base, g_shm_len, MMP_PERM_RW);
    if (g_brk_end > g_brk_base) (void)mmp_set_perm_4k_only(dom, (const void *)g_brk_base, (size_t)(g_brk_end - g_brk_base), MMP_PERM_RW);
    if (g_shootdown_pg) (void)mmp_set_perm_4k_only(dom, g_shootdown_pg, 4096, MMP_PERM_RW);
    uintptr_t tls_lo = (tp_val - 4096ULL) & ~4095ULL;
    (void)mmp_set_perm_4k_only(dom, (const void *)tls_lo, 32768, MMP_PERM_RW);
}

static void *worker_thread_trampoline(void *raw) {
    worker_start_arg_t *arg = (worker_start_arg_t *)raw;
    int wid = arg->worker_id;
    mmp_pin_cpu0();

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

    g_shootdown_pg = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_shootdown_pg != MAP_FAILED) {
        *(volatile uint64_t *)g_shootdown_pg = 0x12345678ULL;
    } else {
        g_shootdown_pg = NULL;
    }

    /* Build Worker PD (10) and Request Template PD (20) at pure 4 KiB L3 granularity */
    populate_4k_domain(&g_worker_dom, 10, tp_val);
    populate_4k_domain(&g_req_dom,    20, tp_val);

    __sync_fetch_and_add(&g_mt_workers_ready, 1);

    /* Run complete in-memory pre-synthesized HTTP wrap-around analysis and exit cleanly */
    run_full_wrap_benchmark(wcycle);
    _exit(0);
}

int ngx_mt_start_worker_threads(ngx_cycle_t *master_cycle, int n_workers, ngx_mt_worker_loop_pt loop_fn) {
    (void)n_workers;
    ngx_mt_num_workers = 1;
    g_mt_workers_ready = 0;
    g_mt_all_workers_launched = 0;
    g_brk_end = ((uintptr_t)wr_sys_brk(0) + 65535ULL) & ~4095ULL;

    g_worker_arenas[0] = arena_create(NGX_MT_ARENA_SIZE, 0, 0);
    g_worker_stacks[0] = mmap(NULL, NGX_MT_STACK_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (!g_worker_arenas[0] || g_worker_stacks[0] == MAP_FAILED) return -1;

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
