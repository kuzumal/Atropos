/*
 * Unified Multi-Worker-Thread Per-User-Request Isolation Evaluation (ngx_mt_req_iso.c)
 *
 * Compares 3 hardware isolation architectures inside Master + 3-Worker-Thread Nginx HTTPS:
 *   ERIM_REQ_ISO_MODE (env or /tmp/erim_req_iso_mode):
 *     0 = Baseline (3 multi-thread workers + private arenas, NO hardware isolation)
 *     1 = AtroposV2: Segment-Isolation + Thread Scheduling-Based Isolation (Domain-Batched)
 *     2 = AtroposV2: Segment-Isolation + Thread Scheduling-Based Isolation (Unbatched 2x btb.flush)
 *     3 = AtroposMPK: MPK-Static  (Cross-worker pkey + pre-tagged request key pool, wrpkru-only)
 *     4 = AtroposMPK: MPK-Dynamic (Cross-worker pkey + per-request pkey_mprotect + wrpkru)
 *     5 = AstroposMMP: MMP-Reuse  (Cross-worker PD + per-worker reusable request PD w/ 4B updates)
 *     6 = AstroposMMP: MMP-Fresh  (Cross-worker PD + fresh per-request PD build + cold PLB)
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
#include "sec_sched.h"
#define ATROPOS_MPK_NO_POSIX_ALIASES 1
#include "mpk.h"
#include "mmp.h"

#ifndef SEG_OP_GET_CTX_SWITCHES
#define SEG_OP_GET_CTX_SWITCHES 7ULL
#endif

typedef int (*ngx_mt_cipher_fn_t)(void *ctx, unsigned char *out,
                                  const unsigned char *in, size_t len);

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
    register uint64_t a7 __asm__("a7") = 214;
    __asm__ __volatile__("ecall" : "+r"(a0) : "r"(a7) : "memory");
    return a0;
}

/* ============================================================================
 * Per-Worker Contiguous Segregated Free-List + Bump Arena Allocator
 * ============================================================================ */

#define ARENA_MAGIC     0xA705A8E0A110C001ULL
#define ARENA_NCLASSES  16
#define ARENA_MIN_SHIFT 5

typedef struct arena_blk_hdr {
    uint64_t magic;
    uint32_t cls;
    uint32_t flags;
    struct arena_blk_hdr *next_free;
    uint64_t pad;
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
static void           *g_master_private_vault = NULL;
static ngx_mt_arena_t *g_worker_arenas[NGX_MT_MAX_WORKERS];
static void           *g_worker_stacks[NGX_MT_MAX_WORKERS];
static pthread_t       g_worker_tids[NGX_MT_MAX_WORKERS];

static __thread ngx_mt_arena_t *t_cur_arena = NULL;
static __thread int             t_worker_id = -1;

/* Shared state visible across Master & Workers */
int ngx_mt_mode = NGX_MT_MODE_PTHREAD;
int ngx_mt_sectest = 0;
int ngx_mt_num_workers = 0;

static int g_req_iso_mode = 0;
static int g_rdcycle_ok   = 0;

/* Shared shm & ELF segment bounds */
static uintptr_t g_elf_rx_base = 0, g_elf_rx_len = 0;
static uintptr_t g_elf_rw_base = 0, g_elf_rw_len = 0;
static uintptr_t g_code_base   = 0, g_code_len   = 0;
static uintptr_t g_brk_base    = 0, g_brk_end    = 0;
static uintptr_t g_shm_base    = 0;
static size_t    g_shm_len     = 0;

/* Synchronization & metrics */
static uint64_t  g_spawn_t0 = 0;
static uint64_t  g_spawn_cycles = 0;
static volatile int g_mt_workers_ready = 0;
static volatile int g_mt_all_workers_launched = 0;
static volatile int *g_fork_ready_cnt = NULL;
static volatile uint64_t g_worker_reqs[NGX_MT_MAX_WORKERS];

/* Per-worker segment slot cache for AtroposV2 (Modes 1 & 2) */
typedef struct {
    uint64_t base;
    uint64_t len;
    uint64_t perm;
} seg_slot_cfg_t;

static __thread seg_slot_cfg_t t_wslots[5]; /* Saved worker Slots 2..6 */
static __thread uint16_t       t_prev_domain = 0xFFFFU;
static __thread uint32_t       t_batch_run   = 0;

/* MPK per-worker & per-request state (Modes 3 & 4) */
static int      g_mpk_stack_pkey[NGX_MT_MAX_WORKERS];
static int      g_mpk_arena_pkey[NGX_MT_MAX_WORKERS];
static int      g_mpk_req_pkey[NGX_MT_MAX_WORKERS];
static void    *g_mpk_req_vault[NGX_MT_MAX_WORKERS];
static __thread uint32_t t_mpk_worker_pkru     = 0;
static __thread uint32_t t_mpk_req_static_pkru = 0;
static __thread uint32_t t_mpk_req_strict_pkru = 0;

/* MMP per-worker lock-free sub-pool & domain state (Modes 5 & 6) */
static mmp_pool_t   g_mmp_root_pool;
static mmp_pool_t   g_worker_mmp_pool[NGX_MT_MAX_WORKERS];
static mmp_domain_t g_worker_dom[NGX_MT_MAX_WORKERS];
static mmp_domain_t g_worker_req_dom[NGX_MT_MAX_WORKERS];
static size_t       g_worker_mmp_scratch[NGX_MT_MAX_WORKERS];
static __thread uintptr_t t_prev_ctx = 0, t_prev_gctx = 0, t_prev_out = 0, t_prev_iv = 0;
static __thread size_t    t_prev_out_len = 0, t_prev_iv_len = 0;
static __thread uint16_t  t_mmp_next_pdid = 1;

/* Atomic per-user-request cycle breakdown & counter metrics */
static volatile uint64_t g_iso_calls          = 0;
static volatile uint64_t g_iso_total_bytes    = 0;
static volatile uint64_t g_iso_setup_cyc      = 0;
static volatile uint64_t g_iso_sched_cyc      = 0;
static volatile uint64_t g_iso_cipher_cyc     = 0;
static volatile uint64_t g_iso_teardown_cyc   = 0;
static volatile uint64_t g_iso_btb_saved      = 0;
static volatile uint64_t g_iso_mprotect_calls = 0;
static volatile uint64_t g_iso_pd_table_bytes = 0;
static volatile uint64_t g_iso_pd_creations   = 0;

/* Cross-worker / per-request security self-test state */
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
    if (p < a->base + 4096 || p >= a->base + a->size) return;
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
 * Master Initialization & ELF Discovery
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
    g_code_base = (uintptr_t)__executable_start & ~4095ULL;
    g_code_len  = (((uintptr_t)_edata - g_code_base) + 4095ULL) & ~4095ULL;
    if (g_elf_rx_len == 0) {
        g_elf_rx_base = g_code_base;
        g_elf_rx_len  = g_code_len;
    }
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
    g_req_iso_mode = read_int_env_or_file("ERIM_REQ_ISO_MODE", "/tmp/erim_req_iso_mode", 0);
    ngx_mt_sectest = read_int_env_or_file("ERIM_MT_SECTEST", "/tmp/erim_mt_sectest", 0);
    /* Always run multi-worker-thread mode in ngx_process_cycle.c */
    ngx_mt_mode    = (g_req_iso_mode == 1 || g_req_iso_mode == 2)
                         ? NGX_MT_MODE_SEG_ISO
                         : NGX_MT_MODE_PTHREAD;

    discover_elf_segments();
    g_brk_base = (uintptr_t)ngx_mt_sys_brk(0) & ~4095ULL;

    /* Hardware-specific Master setup (NEVER touch another bitstream's CSRs!) */
    if (g_req_iso_mode == 1 || g_req_iso_mode == 2) {
        seg_sys_reset_stats();
        sec_sys_set_ctl(SEC_CTL_MOVE_EN | SEC_CTL_REENTRY_EN |
                        (g_req_iso_mode == 1 ? SEC_CTL_BATCH_EN : 0ULL) |
                        SEC_CTL_NONRET_EN | SEC_CTL_TBL_EN | SEC_CTL_USER_CFG);
        sec_sys_set_batch_limit(8ULL);
        sec_sys_set_cooldown(0ULL);
        sec_sys_exec(SEC_CMD_MOVE_CLEAR, 0, 0, 0);
        sec_sys_exec(SEC_CMD_ENTRY_CLEAR, 0, 0, 0);
        sec_sys_exec(SEC_CMD_CLEAR_STATUS, 0, 0, 0);
        sec_sys_reset_stats();
        g_rdcycle_ok = 1;
    } else if (g_req_iso_mode == 3 || g_req_iso_mode == 4) {
        for (int i = 0; i < 3; i++) {
            g_mpk_stack_pkey[i] = mpk_pkey_alloc(0, 0);
            g_mpk_arena_pkey[i] = mpk_pkey_alloc(0, 0);
            g_mpk_req_pkey[i]   = mpk_pkey_alloc(0, 0);
        }
        g_rdcycle_ok = 1;
    } else if (g_req_iso_mode == 5 || g_req_iso_mode == 6) {
        if (mmp_pool_init(&g_mmp_root_pool, 3 * 1024 * 1024) == 0) {
            for (int i = 0; i < 3; i++) {
                size_t off = (size_t)i * (1024 * 1024);
                g_worker_mmp_pool[i].base_va = g_mmp_root_pool.base_va + off;
                g_worker_mmp_pool[i].base_pa = g_mmp_root_pool.base_pa + (uint64_t)off;
                g_worker_mmp_pool[i].size    = 1024 * 1024;
                g_worker_mmp_pool[i].used    = 0;
            }
        }
        mmp_reset_stats();
        (void)mmp_set_ctl(0); /* enables scounteren without turning on MMP for Master */
        g_rdcycle_ok = 1;
    }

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

void ngx_mt_register_shm(void *addr, size_t size) {
    if (addr && size > 0 && g_shm_base == 0) {
        g_shm_base = (uintptr_t)addr;
        g_shm_len  = (size + 4095ULL) & ~4095ULL;
    }
}

void ngx_mt_begin_spawn_timer(int n_workers) {
    ngx_mt_num_workers = n_workers;
    g_mt_workers_ready = 0;
    g_spawn_t0 = g_rdcycle_ok ? ngx_mt_rdcycle() : 0ULL;
}

void ngx_mt_fork_worker_ready(void) {
    if (g_fork_ready_cnt) __sync_fetch_and_add(g_fork_ready_cnt, 1);
}

void ngx_mt_wait_fork_workers_ready(int n_workers) {
    (void)n_workers;
}

/* ============================================================================
 * Per-Worker Hardware Isolation Setup (AtroposV2 / MPK / MMP)
 * ============================================================================ */

static void worker_install_atropos_v2(int wid, void *stack_base, ngx_mt_arena_t *arena) {
    uintptr_t tp_val = 0;
    __asm__ __volatile__("mv %0, tp" : "=r"(tp_val));

    seg_sys_set_enable(0);
    seg_sys_clear_all();

    /* Slot 0 & Slot 1 remain permanently pinned in BOTH worker-mode and request-mode! */
    seg_sys_set_slot(0, (uint64_t)g_code_base, (uint64_t)g_code_len, SEG_PERM_RX | SEG_PERM_L);
    seg_sys_set_slot(1, (uint64_t)(uintptr_t)stack_base, NGX_MT_STACK_SIZE, SEG_PERM_RW | SEG_PERM_L);

    /* Slots 2..6: Worker-level regions (saved in TLS for fast U-mode restore after request!) */
    t_wslots[0].base = (uint64_t)g_elf_rw_base;
    t_wslots[0].len  = (uint64_t)g_elf_rw_len;
    t_wslots[0].perm = SEG_PERM_RW | SEG_PERM_L;

    t_wslots[1].base = g_master_shared_arena ? (uint64_t)g_master_shared_arena->base : 0ULL;
    t_wslots[1].len  = g_master_shared_arena ? (uint64_t)g_master_shared_arena->size : 0ULL;
    t_wslots[1].perm = g_master_shared_arena ? (SEG_PERM_RW | SEG_PERM_L) : 0ULL;

    t_wslots[2].base = (uint64_t)arena->base;
    t_wslots[2].len  = (uint64_t)arena->size;
    t_wslots[2].perm = SEG_PERM_RW | SEG_PERM_L;

    t_wslots[3].base = (g_shm_base && g_shm_len) ? (uint64_t)g_shm_base : 0ULL;
    t_wslots[3].len  = (g_shm_base && g_shm_len) ? (uint64_t)g_shm_len  : 0ULL;
    t_wslots[3].perm = (g_shm_base && g_shm_len) ? SEG_PERM_RW : 0ULL;

    t_wslots[4].base = (g_brk_end > g_brk_base) ? (uint64_t)g_brk_base : 0ULL;
    t_wslots[4].len  = (g_brk_end > g_brk_base) ? (uint64_t)(g_brk_end - g_brk_base) : 0ULL;
    t_wslots[4].perm = (g_brk_end > g_brk_base) ? SEG_PERM_RW : 0ULL;

    for (unsigned s = 0; s < 5; s++) {
        if (t_wslots[s].len > 0) {
            seg_sys_set_slot(2U + s, t_wslots[s].base, t_wslots[s].len, t_wslots[s].perm);
        }
    }

    uintptr_t s_lo = (uintptr_t)stack_base;
    uintptr_t s_hi = s_lo + NGX_MT_STACK_SIZE;
    if (tp_val < s_lo || tp_val >= s_hi) {
        uintptr_t tls_lo = (tp_val - 4096ULL) & ~4095ULL;
        seg_sys_set_slot(7, (uint64_t)tls_lo, 8192ULL, SEG_PERM_RW | SEG_PERM_L);
    }

    /* Enable Segment Enforcement + USER_CFG for fast U-mode per-request tightening */
    seg_sys_set_enable(SEG_CTL_EN | SEG_CTL_TBL_EN | SEG_CTL_USER_CFG);
    (void)wid;
}

static void worker_install_mpk(int wid) {
    uint32_t all_locked = 0;
    for (int i = 0; i < ngx_mt_num_workers; i++) {
        if (g_mpk_stack_pkey[i] > 0) all_locked |= MPK_NONE(g_mpk_stack_pkey[i]);
        if (g_mpk_arena_pkey[i] > 0) all_locked |= MPK_NONE(g_mpk_arena_pkey[i]);
        if (g_mpk_req_pkey[i]   > 0) all_locked |= MPK_NONE(g_mpk_req_pkey[i]);
    }
    /* Worker default: pkey 0 + own stack + own arena RW; all others + req_pkeys AD/WD */
    t_mpk_worker_pkru = all_locked
        & ~MPK_NONE(g_mpk_stack_pkey[wid])
        & ~MPK_NONE(g_mpk_arena_pkey[wid]);

    /* Mode 3 (MPK-Static): unlock req_pkey[wid] in addition to own stack/arena */
    t_mpk_req_static_pkru = t_mpk_worker_pkru & ~MPK_NONE(g_mpk_req_pkey[wid]);

    /* Mode 4 (MPK-Dynamic): unlock ONLY pkey 0 + own stack + req_pkey[wid] (locks own arena!) */
    t_mpk_req_strict_pkru = all_locked
        & ~MPK_NONE(g_mpk_stack_pkey[wid])
        & ~MPK_NONE(g_mpk_req_pkey[wid]);

    wrpkru(t_mpk_worker_pkru);
}

static void master_build_mmp_worker_domains(int wid) {
    mmp_pool_t *pool = &g_worker_mmp_pool[wid];
    uint16_t w_pdid  = (uint16_t)(10 + wid);
    uint16_t r_pdid  = (uint16_t)(20 + wid);

    /* Worker-level domain: default NONE; allow ONLY own stack, own arena, own MMP pool, code, shared */
    (void)mmp_domain_init(&g_worker_dom[wid], pool, w_pdid, MMP_PERM_NONE);
    (void)mmp_set_perm(&g_worker_dom[wid], (const void *)g_code_base, (size_t)g_code_len, MMP_PERM_RWX);
    (void)mmp_set_perm(&g_worker_dom[wid], (const void *)g_elf_rw_base, (size_t)g_elf_rw_len, MMP_PERM_RW);
    if (g_master_shared_arena) {
        (void)mmp_set_perm(&g_worker_dom[wid], (const void *)g_master_shared_arena->base,
                           g_master_shared_arena->size, MMP_PERM_RW);
    }
    (void)mmp_set_perm(&g_worker_dom[wid], g_worker_stacks[wid], NGX_MT_STACK_SIZE, MMP_PERM_RW);
    (void)mmp_set_perm(&g_worker_dom[wid], (const void *)g_worker_arenas[wid]->base,
                       g_worker_arenas[wid]->size, MMP_PERM_RW);
    (void)mmp_set_perm(&g_worker_dom[wid], pool->base_va, pool->size, MMP_PERM_RW);
    if (g_shm_base && g_shm_len) {
        (void)mmp_set_perm(&g_worker_dom[wid], (const void *)g_shm_base, g_shm_len, MMP_PERM_RW);
    }
    if (g_brk_end > g_brk_base) {
        (void)mmp_set_perm(&g_worker_dom[wid], (const void *)g_brk_base,
                           (size_t)(g_brk_end - g_brk_base), MMP_PERM_RW);
    }

    /* Per-request reusable domain (Mode 5): default NONE; statically ONLY code + own stack */
    (void)mmp_domain_init(&g_worker_req_dom[wid], pool, r_pdid, MMP_PERM_NONE);
    (void)mmp_set_perm(&g_worker_req_dom[wid], (const void *)g_code_base, (size_t)g_code_len, MMP_PERM_RWX);
    (void)mmp_set_perm(&g_worker_req_dom[wid], g_worker_stacks[wid], NGX_MT_STACK_SIZE, MMP_PERM_RW);

    g_worker_mmp_scratch[wid] = (pool->used + 4095ULL) & ~4095ULL;
}

static void worker_install_mmp(int wid) {
    uintptr_t tp_val = 0;
    __asm__ __volatile__("mv %0, tp" : "=r"(tp_val));
    uintptr_t s_lo = (uintptr_t)g_worker_stacks[wid];
    uintptr_t s_hi = s_lo + NGX_MT_STACK_SIZE;
    if (tp_val < s_lo || tp_val >= s_hi) {
        uintptr_t tls_lo = (tp_val - 4096ULL) & ~4095ULL;
        (void)mmp_set_perm(&g_worker_dom[wid], (const void *)tls_lo, 8192, MMP_PERM_RW);
        (void)mmp_set_perm(&g_worker_req_dom[wid], (const void *)tls_lo, 8192, MMP_PERM_RW);
        g_worker_mmp_scratch[wid] = (g_worker_mmp_pool[wid].used + 4095ULL) & ~4095ULL;
    }

    (void)mmp_set_ctl(MMP_CTL_USER_CFG);
    mmp_flush_pdid((uint16_t)(10 + wid));
    mmp_flush_pdid((uint16_t)(20 + wid));
    mmp_switch(&g_worker_dom[wid]);
    (void)mmp_set_ctl(MMP_CTL_EN | MMP_CTL_USER_CFG);
}

/* ============================================================================
 * Per-User-Request Isolation Wrapper (Called from OpenSSL aes_gcm_tls_cipher)
 * ============================================================================ */

typedef struct {
    uintptr_t start;
    size_t    len;
} mpk_page_range_t;

static void mpk_add_page_range(mpk_page_range_t *ranges, int *cnt,
                               uintptr_t arena_lo, uintptr_t arena_hi,
                               const void *ptr, size_t sz)
{
    if (!ptr || sz == 0) return;
    uintptr_t a = (uintptr_t)ptr;
    if (a < arena_lo || a >= arena_hi) return;
    uintptr_t p_start = a & ~4095ULL;
    uintptr_t p_end   = (a + sz + 4095ULL) & ~4095ULL;
    if (p_start < arena_lo) p_start = arena_lo;
    if (p_end > arena_hi) p_end = arena_hi;
    if (p_end <= p_start) return;

    /* Merge or deduplicate overlapping/adjacent ranges */
    for (int i = 0; i < *cnt; i++) {
        uintptr_t r_end = ranges[i].start + ranges[i].len;
        if (p_start <= r_end && p_end >= ranges[i].start) {
            if (p_start < ranges[i].start) ranges[i].start = p_start;
            if (p_end > r_end) r_end = p_end;
            ranges[i].len = (size_t)(r_end - ranges[i].start);
            return;
        }
    }
    if (*cnt < 4) {
        ranges[*cnt].start = p_start;
        ranges[*cnt].len   = (size_t)(p_end - p_start);
        (*cnt)++;
    }
}

void ngx_mt_dump_stats(void);

int ngx_mt_run_isolated_request(ngx_mt_cipher_fn_t fn,
                                void *ctx, size_t ctx_sz,
                                void *gctx, size_t gctx_sz,
                                void *iv, size_t iv_len,
                                unsigned char *out,
                                const unsigned char *in,
                                size_t len)
{
    int mode = g_req_iso_mode;
    int wid  = t_worker_id;

    if (mode <= 0 || wid < 0) {
        return fn(ctx, out, in, len);
    }

    int rv;
    uint64_t t0 = 0, t1 = 0, t2 = 0, t3 = 0, t4 = 0;
    int iv_external = (iv != NULL && iv_len > 0 &&
                       ((uintptr_t)iv < (uintptr_t)ctx || (uintptr_t)iv >= (uintptr_t)ctx + ctx_sz) &&
                       ((uintptr_t)iv < (uintptr_t)gctx || (uintptr_t)iv >= (uintptr_t)gctx + gctx_sz));

    if (mode == 1 || mode == 2) {
        /* -------------------------------------------------------------------
         * AtroposV2: Sub-Page Byte-Granular Segment Tightening + All 4 HW
         * Thread-Scheduling Isolation Policies (Move + Reentry + BTB + Watchdog)
         * ------------------------------------------------------------------- */
        seg_slot_cfg_t saved[5];
        for (int s = 0; s < 5; s++) saved[s] = t_wslots[s];

        uint16_t dom_id  = (uint16_t)((((uintptr_t)ctx) >> 6) & 0xFFFFU);
        uint64_t tid_tag = (uint64_t)(((uint32_t)(wid + 1) << 16) | dom_id | 1U);
        uint64_t entry   = (uint64_t)(uintptr_t)ctx;
        uint64_t out_va  = (uint64_t)(uintptr_t)out;

        t0 = ngx_mt_rdcycle();
        /* Tighten Slots 2..6 to strictly this user request's objects (Slots 0,1 stay pinned!) */
        seg_user_set_en(0);
        seg_user_set_slot(2, (uint64_t)(uintptr_t)ctx,  (uint64_t)ctx_sz,  SEG_PERM_RW);
        seg_user_set_slot(3, (uint64_t)(uintptr_t)gctx, (uint64_t)gctx_sz, SEG_PERM_RW);
        if (out != NULL && len > 0) {
            seg_user_set_slot(4, out_va, (uint64_t)len, SEG_PERM_RW);
        } else {
            seg_user_set_slot(4, 0, 0, 0);
        }
        if (iv_external) {
            seg_user_set_slot(5, (uint64_t)(uintptr_t)iv, (uint64_t)iv_len, SEG_PERM_RW);
        } else {
            seg_user_set_slot(5, 0, 0, 0);
        }
        seg_user_set_slot(6, 0, 0, 0);
        t1 = ngx_mt_rdcycle();

        /* Policy 2 (Reentry Control): HW ReentryCache claim */
        (void)sec_user_exec(SEC_CMD_ENTRY_ENTER, entry, tid_tag, 0);

        /* Policy 3 (Spectre Mitigation): explicit btb.flush (batched in M1, unbatched in M2) */
        if (mode == 2) {
            sec_btb_flush();
        } else {
            if (dom_id != t_prev_domain || t_batch_run >= 8U) {
                sec_btb_flush();
                t_prev_domain = dom_id;
                t_batch_run = 1U;
            } else {
                t_batch_run++;
                __sync_fetch_and_add(&g_iso_btb_saved, 2ULL);
            }
        }

        /* Policy 1 (Zero-Copy HW Move) + Policy 4 (S-mode HW Watchdog arm) */
        sec_sys_xcall_arm(50000000ULL, out_va, (uint64_t)len, tid_tag);

        /* Enter strictly isolated per-user-request segment compartment */
        seg_user_set_en(1);
        t2 = ngx_mt_rdcycle();

        rv = fn(ctx, out, in, len);

        t3 = ngx_mt_rdcycle();
        seg_user_set_en(0);

        /* Disarm Watchdog + release Move + release Reentry */
        sec_sys_xcall_disarm(out_va, (uint64_t)len);
        (void)sec_user_exec(SEC_CMD_ENTRY_EXIT, entry, tid_tag, 0);
        if (mode == 2) {
            sec_btb_flush();
        }

        /* Restore Worker wid's worker-level segments (Slots 2..6) from local stack copy */
        for (unsigned s = 0; s < 5; s++) {
            seg_user_set_slot(2U + s, saved[s].base, saved[s].len, saved[s].perm);
        }
        seg_user_set_en(1);
        t4 = ngx_mt_rdcycle();

    } else if (mode == 3) {
        /* -------------------------------------------------------------------
         * AtroposMPK Mode 3 (MPK-Static): Pre-Tagged Request Key Pool (wrpkru-only)
         * ------------------------------------------------------------------- */
        uint32_t w_pkru = t_mpk_worker_pkru;
        uint32_t r_pkru = t_mpk_req_static_pkru;
        volatile uint64_t *vault = (volatile uint64_t *)g_mpk_req_vault[wid];

        t0 = ngx_mt_rdcycle();
        t1 = t0;
        wrpkru(r_pkru);
        if (vault) *vault = *vault + 1ULL;
        t2 = ngx_mt_rdcycle();

        rv = fn(ctx, out, in, len);

        t3 = ngx_mt_rdcycle();
        wrpkru(w_pkru);
        t4 = ngx_mt_rdcycle();

    } else if (mode == 4) {
        /* -------------------------------------------------------------------
         * AtroposMPK Mode 4 (MPK-Dynamic): Per-Request pkey_mprotect + wrpkru
         *   Re-tags the 4 KiB pages covering ctx/gctx/iv/out into req_pkey[wid],
         *   locks Worker wid's own Arena pkey via wrpkru, executes cipher,
         *   then restores wrpkru and re-tags pages back to arena_pkey[wid].
         * ------------------------------------------------------------------- */
        mpk_page_range_t ranges[4];
        int nranges = 0;
        uintptr_t a_lo = g_worker_arenas[wid]->base + 4096ULL;
        uintptr_t a_hi = g_worker_arenas[wid]->base + g_worker_arenas[wid]->size;
        int req_pk   = g_mpk_req_pkey[wid];
        int arena_pk = g_mpk_arena_pkey[wid];
        uint32_t w_pkru = t_mpk_worker_pkru;
        uint32_t r_pkru = t_mpk_req_strict_pkru;

        t0 = ngx_mt_rdcycle();
        mpk_add_page_range(ranges, &nranges, a_lo, a_hi, ctx,  ctx_sz);
        mpk_add_page_range(ranges, &nranges, a_lo, a_hi, gctx, gctx_sz);
        if (iv_external) mpk_add_page_range(ranges, &nranges, a_lo, a_hi, iv, iv_len);
        if (out && len)  mpk_add_page_range(ranges, &nranges, a_lo, a_hi, out, len);
        for (int r = 0; r < nranges; r++) {
            (void)mpk_pkey_mprotect((void *)ranges[r].start, ranges[r].len,
                                    PROT_READ | PROT_WRITE, req_pk);
        }
        t1 = ngx_mt_rdcycle();

        wrpkru(r_pkru);
        t2 = ngx_mt_rdcycle();

        rv = fn(ctx, out, in, len);

        t3 = ngx_mt_rdcycle();
        wrpkru(w_pkru);
        for (int r = 0; r < nranges; r++) {
            (void)mpk_pkey_mprotect((void *)ranges[r].start, ranges[r].len,
                                    PROT_READ | PROT_WRITE, arena_pk);
        }
        t4 = ngx_mt_rdcycle();

        __sync_fetch_and_add(&g_iso_mprotect_calls, (uint64_t)(nranges * 2));

    } else if (mode == 5) {
        /* -------------------------------------------------------------------
         * AstroposMMP Mode 5 (MMP-Reuse): Per-Worker Reusable Request PD + 4B Update
         * ------------------------------------------------------------------- */
        mmp_domain_t *rdom = &g_worker_req_dom[wid];
        uint16_t w_pdid    = g_worker_dom[wid].pdid;
        uint64_t w_pa      = g_worker_dom[wid].l0_pa; /* saved on allowed stack! */
        uint16_t r_pdid    = rdom->pdid;
        int changed = 0;

        t0 = ngx_mt_rdcycle();
        if (t_prev_ctx != (uintptr_t)ctx) {
            if (t_prev_ctx) (void)mmp_set_perm(rdom, (const void *)t_prev_ctx, ctx_sz, MMP_PERM_NONE);
            (void)mmp_set_perm(rdom, ctx, ctx_sz, MMP_PERM_RW);
            t_prev_ctx = (uintptr_t)ctx;
            changed = 1;
        }
        if (t_prev_gctx != (uintptr_t)gctx) {
            if (t_prev_gctx) (void)mmp_set_perm(rdom, (const void *)t_prev_gctx, gctx_sz, MMP_PERM_NONE);
            (void)mmp_set_perm(rdom, gctx, gctx_sz, MMP_PERM_RW);
            t_prev_gctx = (uintptr_t)gctx;
            changed = 1;
        }
        if (iv_external) {
            if (t_prev_iv != (uintptr_t)iv || t_prev_iv_len != iv_len) {
                if (t_prev_iv) (void)mmp_set_perm(rdom, (const void *)t_prev_iv, t_prev_iv_len, MMP_PERM_NONE);
                (void)mmp_set_perm(rdom, iv, iv_len, MMP_PERM_RW);
                t_prev_iv = (uintptr_t)iv;
                t_prev_iv_len = iv_len;
                changed = 1;
            }
        }
        if (out != NULL && len > 0) {
            if (t_prev_out != (uintptr_t)out || t_prev_out_len != len) {
                if (t_prev_out) (void)mmp_set_perm(rdom, (const void *)t_prev_out, t_prev_out_len, MMP_PERM_NONE);
                (void)mmp_set_perm(rdom, out, len, MMP_PERM_RW);
                t_prev_out = (uintptr_t)out;
                t_prev_out_len = len;
                changed = 1;
            }
        }
        if (changed) {
            mmp_flush_pdid(r_pdid);
        }
        uint64_t r_pa = rdom->l0_pa;
        t1 = ngx_mt_rdcycle();

        mmp_switch_raw(r_pdid, r_pa);
        t2 = ngx_mt_rdcycle();

        rv = fn(ctx, out, in, len);

        t3 = ngx_mt_rdcycle();
        mmp_switch_raw(w_pdid, w_pa);
        t4 = ngx_mt_rdcycle();

    } else {
        /* -------------------------------------------------------------------
         * AstroposMMP Mode 6 (MMP-Fresh): Fresh Per-Request 4-Level + 4B PD + Cold PLB
         * ------------------------------------------------------------------- */
        mmp_pool_t *pool = &g_worker_mmp_pool[wid];
        mmp_domain_t fresh_dom;
        uint16_t w_pdid = g_worker_dom[wid].pdid;
        uint64_t w_pa   = g_worker_dom[wid].l0_pa; /* saved on allowed stack! */
        uint16_t fresh_pdid = (uint16_t)(100U + (uint32_t)wid * 10000U + (uint32_t)t_mmp_next_pdid++);
        if (t_mmp_next_pdid >= 9900U) t_mmp_next_pdid = 1U;

        t0 = ngx_mt_rdcycle();
        pool->used = g_worker_mmp_scratch[wid];
        size_t before_used = pool->used;
        int ok = 1;
        if (mmp_domain_init(&fresh_dom, pool, fresh_pdid, MMP_PERM_NONE) != 0) ok = 0;
        if (ok && mmp_set_perm(&fresh_dom, (const void *)g_code_base, (size_t)g_code_len, MMP_PERM_RWX) != 0) ok = 0;
        if (ok && mmp_set_perm(&fresh_dom, g_worker_stacks[wid], NGX_MT_STACK_SIZE, MMP_PERM_RW) != 0) ok = 0;
        if (ok && mmp_set_perm(&fresh_dom, ctx, ctx_sz, MMP_PERM_RW) != 0) ok = 0;
        if (ok && mmp_set_perm(&fresh_dom, gctx, gctx_sz, MMP_PERM_RW) != 0) ok = 0;
        if (ok && iv_external && mmp_set_perm(&fresh_dom, iv, iv_len, MMP_PERM_RW) != 0) ok = 0;
        if (ok && out && len && mmp_set_perm(&fresh_dom, out, len, MMP_PERM_RW) != 0) ok = 0;
        size_t tbl_bytes = pool->used - before_used;
        uint64_t fresh_pa = fresh_dom.l0_pa;
        t1 = ngx_mt_rdcycle();

        if (ok) {
            mmp_switch_raw(fresh_pdid, fresh_pa);
            t2 = ngx_mt_rdcycle();
            rv = fn(ctx, out, in, len);
            t3 = ngx_mt_rdcycle();
            mmp_switch_raw(w_pdid, w_pa);
            mmp_flush_pdid(fresh_pdid);
            t4 = ngx_mt_rdcycle();
            __sync_fetch_and_add(&g_iso_pd_creations, 1ULL);
            __sync_fetch_and_add(&g_iso_pd_table_bytes, (uint64_t)tbl_bytes);
        } else {
            t2 = t1;
            rv = fn(ctx, out, in, len);
            t3 = ngx_mt_rdcycle();
            t4 = t3;
        }
    }

    uint64_t c = __sync_add_and_fetch(&g_iso_calls, 1ULL);
    __sync_fetch_and_add(&g_iso_total_bytes,  (uint64_t)len);
    __sync_fetch_and_add(&g_iso_setup_cyc,    t1 - t0);
    __sync_fetch_and_add(&g_iso_sched_cyc,    t2 - t1);
    __sync_fetch_and_add(&g_iso_cipher_cyc,   t3 - t2);
    __sync_fetch_and_add(&g_iso_teardown_cyc, t4 - t3);

    if ((c & 15ULL) == 0ULL || c <= 4ULL) {
        ngx_mt_dump_stats();
    }
    return rv;
}

/* ============================================================================
 * Live Cross-Worker & Per-Request Hardware Security Self-Test (All 3 Backends)
 * ============================================================================ */

static void sec_fault_handler(int sig) {
    t_sec_caught_sig = sig;
    siglongjmp(t_sec_jmp, 1);
}

static void run_sectest_worker0(int wid, void *stack_base, ngx_mt_arena_t *arena) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = sec_fault_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_NODEFER;
    sigaction(SIGBUS, &sa, NULL);
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGILL, &sa, NULL);

    int peer_id = (ngx_mt_num_workers > 1) ? 1 : 0;
    volatile uint64_t *peer_secret  = (volatile uint64_t *)(uintptr_t)g_worker_arenas[peer_id];
    volatile uint64_t *master_vault = (volatile uint64_t *)g_master_private_vault;

    int p1 = 0, p2 = 0, p3 = 0, p4 = 0;
    char buf[1024];
    int n = 0;

    if (g_req_iso_mode == 1 || g_req_iso_mode == 2) {
        /* AtroposV2: own arena, peer arena blocked, master vault blocked, same-page per-request Heartbleed blocked */
        if (*(volatile uint64_t *)arena->base == (0x5EC0000000000000ULL | (uint64_t)(wid + 1))) p1 = 1;

        struct seg_stats sb, sa_st;
        seg_sys_get_stats(&sb);
        t_sec_caught_sig = 0;
        if (sigsetjmp(t_sec_jmp, 1) == 0) { volatile uint64_t x = *peer_secret; (void)x; }
        else if (t_sec_caught_sig == SIGBUS || t_sec_caught_sig == SIGSEGV) {
            seg_sys_get_stats(&sa_st);
            if (sa_st.fault > sb.fault) p2 = 1;
        }
        worker_install_atropos_v2(wid, stack_base, arena);

        seg_sys_get_stats(&sb);
        t_sec_caught_sig = 0;
        if (sigsetjmp(t_sec_jmp, 1) == 0) { volatile uint64_t x = *master_vault; (void)x; }
        else if (t_sec_caught_sig == SIGBUS || t_sec_caught_sig == SIGSEGV) {
            seg_sys_get_stats(&sa_st);
            if (sa_st.fault > sb.fault) p3 = 1;
        }
        worker_install_atropos_v2(wid, stack_base, arena);

        /* Test 4: Same-4KB-page per-request isolation (Key A vs Key B, 128B apart on same page!) */
        uint8_t *same_pg = (uint8_t *)ngx_mt_arena_memalign(4096, 4096);
        volatile uint64_t *key_a = (volatile uint64_t *)(same_pg + 64);
        volatile uint64_t *key_b = (volatile uint64_t *)(same_pg + 192);
        *key_a = 0x1111222233334444ULL;
        *key_b = 0x9999888877776666ULL;

        seg_sys_get_stats(&sb);
        seg_user_set_en(0);
        seg_user_set_slot(2, (uint64_t)(uintptr_t)key_a, 64, SEG_PERM_RW);
        seg_user_set_slot(3, 0, 0, 0);
        seg_user_set_slot(4, 0, 0, 0);
        seg_user_set_slot(5, 0, 0, 0);
        seg_user_set_slot(6, 0, 0, 0);
        seg_user_set_en(1);

        int read_a_ok = (*key_a == 0x1111222233334444ULL);
        t_sec_caught_sig = 0;
        if (sigsetjmp(t_sec_jmp, 1) == 0) { volatile uint64_t leak = *key_b; (void)leak; }
        else if (t_sec_caught_sig == SIGBUS || t_sec_caught_sig == SIGSEGV) {
            seg_sys_get_stats(&sa_st);
            if (read_a_ok && sa_st.fault > sb.fault) p4 = 1;
        }
        worker_install_atropos_v2(wid, stack_base, arena);

        n = snprintf(buf, sizeof(buf),
            "=== SECTEST AtroposV2 (mode=%d) ===\n"
            "[1] Worker 0 own arena RW: %s\n"
            "[2] Worker 0 -> Worker 1 arena READ blocked (SIGBUS): %s\n"
            "[3] Worker 0 -> Master vault READ blocked (SIGBUS): %s\n"
            "[4] Same-4KB-page Req A -> Req B key READ blocked (SIGBUS): %s\n"
            "RESULT: %d/4\n",
            g_req_iso_mode, p1?"PASS":"FAIL", p2?"PASS":"FAIL", p3?"PASS":"FAIL", p4?"PASS":"FAIL", p1+p2+p3+p4);
        seg_sys_set_enable(0);

    } else if (g_req_iso_mode == 3 || g_req_iso_mode == 4) {
        if (*(volatile uint64_t *)arena->base == (0x5EC0000000000000ULL | (uint64_t)(wid + 1))) p1 = 1;

        t_sec_caught_sig = 0;
        if (sigsetjmp(t_sec_jmp, 1) == 0) { volatile uint64_t x = *peer_secret; (void)x; }
        else if (t_sec_caught_sig == SIGSEGV) p2 = 1;
        wrpkru(t_mpk_worker_pkru);

        t_sec_caught_sig = 0;
        if (sigsetjmp(t_sec_jmp, 1) == 0) { *peer_secret = 0xBADULL; }
        else if (t_sec_caught_sig == SIGSEGV) p3 = 1;
        wrpkru(t_mpk_worker_pkru);

        /* Test 4: Strict per-request compartment locks Worker 0's own Arena! */
        wrpkru(t_mpk_req_strict_pkru);
        t_sec_caught_sig = 0;
        if (sigsetjmp(t_sec_jmp, 1) == 0) { volatile uint64_t x = *(volatile uint64_t *)arena->base; (void)x; }
        else if (t_sec_caught_sig == SIGSEGV) p4 = 1;
        wrpkru(0);

        n = snprintf(buf, sizeof(buf),
            "=== SECTEST AtroposMPK (mode=%d) ===\n"
            "[1] Worker 0 own arena RW: %s\n"
            "[2] Worker 0 -> Worker 1 arena READ blocked (SIGSEGV/PKRU): %s\n"
            "[3] Worker 0 -> Worker 1 arena WRITE blocked (SIGSEGV/PKRU): %s\n"
            "[4] Per-Request strict PKRU -> Worker 0 arena blocked (SIGSEGV): %s\n"
            "RESULT: %d/4\n",
            g_req_iso_mode, p1?"PASS":"FAIL", p2?"PASS":"FAIL", p3?"PASS":"FAIL", p4?"PASS":"FAIL", p1+p2+p3+p4);

    } else if (g_req_iso_mode == 5 || g_req_iso_mode == 6) {
        if (*(volatile uint64_t *)arena->base == (0x5EC0000000000000ULL | (uint64_t)(wid + 1))) p1 = 1;

        mmp_stats_t sb, sa_st;
        mmp_read_stats_fast(&sb);
        t_sec_caught_sig = 0;
        if (sigsetjmp(t_sec_jmp, 1) == 0) { volatile uint64_t x = *peer_secret; (void)x; }
        else if (t_sec_caught_sig == SIGBUS || t_sec_caught_sig == SIGSEGV) {
            mmp_read_stats_fast(&sa_st);
            if (sa_st.fault > sb.fault) p2 = 1;
        }
        worker_install_mmp(wid);

        mmp_read_stats_fast(&sb);
        t_sec_caught_sig = 0;
        if (sigsetjmp(t_sec_jmp, 1) == 0) { volatile uint64_t x = *master_vault; (void)x; }
        else if (t_sec_caught_sig == SIGBUS || t_sec_caught_sig == SIGSEGV) {
            mmp_read_stats_fast(&sa_st);
            if (sa_st.fault > sb.fault) p3 = 1;
        }
        worker_install_mmp(wid);

        /* Test 4: Same-4KB-page 4B-word isolation (Key A vs Key B, 128B apart on same page!) */
        uint8_t *same_pg = (uint8_t *)ngx_mt_arena_memalign(4096, 4096);
        volatile uint64_t *key_a = (volatile uint64_t *)(same_pg + 64);
        volatile uint64_t *key_b = (volatile uint64_t *)(same_pg + 192);
        *key_a = 0x1111222233334444ULL;
        *key_b = 0x9999888877776666ULL;

        uint64_t w_pa = g_worker_dom[wid].l0_pa;
        (void)mmp_set_perm(&g_worker_req_dom[wid], (const void *)key_a, 64, MMP_PERM_RW);
        mmp_flush_pdid(g_worker_req_dom[wid].pdid);
        mmp_read_stats_fast(&sb);
        mmp_switch_raw(g_worker_req_dom[wid].pdid, g_worker_req_dom[wid].l0_pa);
        int read_a_ok = (*key_a == 0x1111222233334444ULL);
        t_sec_caught_sig = 0;
        if (sigsetjmp(t_sec_jmp, 1) == 0) { volatile uint64_t leak = *key_b; (void)leak; }
        else if (t_sec_caught_sig == SIGBUS || t_sec_caught_sig == SIGSEGV) {
            mmp_read_stats_fast(&sa_st);
            if (read_a_ok && sa_st.fault > sb.fault) p4 = 1;
        }
        mmp_switch_raw(g_worker_dom[wid].pdid, w_pa);
        (void)mmp_set_ctl(0);

        n = snprintf(buf, sizeof(buf),
            "=== SECTEST AstroposMMP (mode=%d) ===\n"
            "[1] Worker 0 own arena RW: %s\n"
            "[2] Worker 0 -> Worker 1 arena READ blocked (SIGBUS/MMP): %s\n"
            "[3] Worker 0 -> Master vault READ blocked (SIGBUS/MMP): %s\n"
            "[4] Same-4KB-page Req A -> Req B 4B key READ blocked (SIGBUS/MMP): %s\n"
            "RESULT: %d/4\n",
            g_req_iso_mode, p1?"PASS":"FAIL", p2?"PASS":"FAIL", p3?"PASS":"FAIL", p4?"PASS":"FAIL", p1+p2+p3+p4);
    }

    int fd = open("/tmp/nginx_mt_sectest.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0 && n > 0) { (void)write(fd, buf, (size_t)n); close(fd); }
    (void)write(1, buf, (size_t)n);
    _exit((p1 && p2 && p3 && p4) ? 0 : 1);
}

/* ============================================================================
 * Worker Thread Launch & Cycle Cloning
 * ============================================================================ */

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

static void *worker_thread_trampoline(void *raw) {
    worker_start_arg_t *arg = (worker_start_arg_t *)raw;
    int wid = arg->worker_id;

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

    /* Install per-worker hardware isolation for the active backend */
    if (g_req_iso_mode == 1 || g_req_iso_mode == 2) {
        worker_install_atropos_v2(wid, g_worker_stacks[wid], g_worker_arenas[wid]);
    } else if (g_req_iso_mode == 3 || g_req_iso_mode == 4) {
        worker_install_mpk(wid);
    } else if (g_req_iso_mode == 5 || g_req_iso_mode == 6) {
        worker_install_mmp(wid);
    }

    __sync_fetch_and_add(&g_mt_workers_ready, 1);

    if (ngx_mt_sectest && g_req_iso_mode > 0) {
        while (g_mt_workers_ready < ngx_mt_num_workers) sched_yield();
        if (wid == 0) {
            run_sectest_worker0(wid, g_worker_stacks[wid], g_worker_arenas[wid]);
        } else {
            while (!ngx_terminate && !ngx_quit) sched_yield();
        }
        return NULL;
    }

    arg->loop_fn(wcycle, wid);

    if (g_req_iso_mode == 1 || g_req_iso_mode == 2) {
        seg_sys_set_enable(0);
    } else if (g_req_iso_mode == 3 || g_req_iso_mode == 4) {
        wrpkru(0);
    } else if (g_req_iso_mode == 5 || g_req_iso_mode == 6) {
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

    g_brk_end = ((uintptr_t)ngx_mt_sys_brk(0) + 65535ULL) & ~4095ULL;
    ngx_mt_begin_spawn_timer(n_workers);

    for (int i = 0; i < n_workers; i++) {
        g_worker_reqs[i] = 0;
        g_worker_arenas[i] = arena_create(NGX_MT_ARENA_SIZE, i, 0);
        g_worker_stacks[i] = mmap(NULL, NGX_MT_STACK_SIZE, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (!g_worker_arenas[i] || g_worker_stacks[i] == MAP_FAILED) return -1;

        if (g_req_iso_mode == 3 || g_req_iso_mode == 4) {
            (void)mpk_pkey_mprotect(g_worker_arenas[i], NGX_MT_ARENA_SIZE,
                                    PROT_READ | PROT_WRITE, g_mpk_arena_pkey[i]);
            (void)mpk_pkey_mprotect(g_worker_stacks[i], NGX_MT_STACK_SIZE,
                                    PROT_READ | PROT_WRITE, g_mpk_stack_pkey[i]);
            g_mpk_req_vault[i] = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (g_mpk_req_vault[i] != MAP_FAILED) {
                *(volatile uint64_t *)g_mpk_req_vault[i] = 0;
                (void)mpk_pkey_mprotect(g_mpk_req_vault[i], 4096,
                                        PROT_READ | PROT_WRITE, g_mpk_req_pkey[i]);
            }
        } else if (g_req_iso_mode == 5 || g_req_iso_mode == 6) {
            master_build_mmp_worker_domains(i);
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
        pthread_attr_destroy(&attr);
    }

    g_mt_all_workers_launched = 1;
    while (g_mt_workers_ready < n_workers) {
        sched_yield();
    }
    if (g_rdcycle_ok) {
        g_spawn_cycles = ngx_mt_rdcycle() - g_spawn_t0;
    }
    ngx_mt_dump_stats();
    return 0;
}

void ngx_mt_note_request(void) {
    if (t_worker_id >= 0 && t_worker_id < NGX_MT_MAX_WORKERS) {
        uint64_t c = __sync_add_and_fetch(&g_worker_reqs[t_worker_id], 1ULL);
        if ((c & 3ULL) == 0ULL || c == 1ULL) {
            ngx_mt_dump_stats();
        }
    }
}

void ngx_mt_dump_stats(void) {
    uint64_t total_reqs = 0;
    for (int i = 0; i < ngx_mt_num_workers; i++) total_reqs += g_worker_reqs[i];

    uint64_t calls = g_iso_calls;
    uint64_t avg_setup  = calls ? (g_iso_setup_cyc    / calls) : 0ULL;
    uint64_t avg_sched  = calls ? (g_iso_sched_cyc    / calls) : 0ULL;
    uint64_t avg_cipher = calls ? (g_iso_cipher_cyc   / calls) : 0ULL;
    uint64_t avg_td     = calls ? (g_iso_teardown_cyc / calls) : 0ULL;

    char buf[1024];
    int n = 0;

    if (g_req_iso_mode == 1 || g_req_iso_mode == 2) {
        struct seg_stats st;
        struct sec_sched_stats_ext sc;
        memset(&st, 0, sizeof(st));
        memset(&sc, 0, sizeof(sc));
        seg_sys_get_stats(&st);
        sec_sys_get_stats(&sc);
        long ctx_sw = ngx_mt_get_ctx_switches();
        uint64_t tot = st.hit + st.miss;
        uint64_t hr_x100 = tot ? (st.hit * 10000ULL) / tot : 10000ULL;

        n = snprintf(buf, sizeof(buf),
            "mode=%d workers=%d spawn_cyc=%llu total_reqs=%llu w0=%llu w1=%llu w2=%llu "
            "iso_calls=%llu iso_bytes=%llu avg_setup=%llu avg_sched=%llu avg_cipher=%llu avg_td=%llu "
            "hw_hit=%llu hw_miss=%llu hit_rate_x100=%llu hw_fault=%llu ctx_sw=%ld "
            "move_ok=%llu move_conf=%llu reentry_ok=%llu reentry_blk=%llu "
            "btb_flush=%llu btb_saved=%llu cache_hit=%llu cache_refill=%llu\n",
            g_req_iso_mode, ngx_mt_num_workers, (unsigned long long)g_spawn_cycles,
            (unsigned long long)total_reqs,
            (unsigned long long)g_worker_reqs[0], (unsigned long long)g_worker_reqs[1],
            (unsigned long long)g_worker_reqs[2],
            (unsigned long long)calls, (unsigned long long)g_iso_total_bytes,
            (unsigned long long)avg_setup, (unsigned long long)avg_sched,
            (unsigned long long)avg_cipher, (unsigned long long)avg_td,
            (unsigned long long)st.hit, (unsigned long long)st.miss,
            (unsigned long long)hr_x100, (unsigned long long)st.fault, ctx_sw,
            (unsigned long long)sc.move_ok, (unsigned long long)sc.move_conflict,
            (unsigned long long)sc.reentry_ok, (unsigned long long)sc.reentry_block,
            (unsigned long long)sc.btb_flush, (unsigned long long)g_iso_btb_saved,
            (unsigned long long)sc.cache_hit, (unsigned long long)sc.cache_refill);
    } else if (g_req_iso_mode == 3 || g_req_iso_mode == 4) {
        uint64_t wr_cnt = mpk_get_wr_cnt();
        n = snprintf(buf, sizeof(buf),
            "mode=%d workers=%d spawn_cyc=%llu total_reqs=%llu w0=%llu w1=%llu w2=%llu "
            "iso_calls=%llu iso_bytes=%llu avg_setup=%llu avg_sched=%llu avg_cipher=%llu avg_td=%llu "
            "upkru_cnt=%llu mprotect_calls=%llu\n",
            g_req_iso_mode, ngx_mt_num_workers, (unsigned long long)g_spawn_cycles,
            (unsigned long long)total_reqs,
            (unsigned long long)g_worker_reqs[0], (unsigned long long)g_worker_reqs[1],
            (unsigned long long)g_worker_reqs[2],
            (unsigned long long)calls, (unsigned long long)g_iso_total_bytes,
            (unsigned long long)avg_setup, (unsigned long long)avg_sched,
            (unsigned long long)avg_cipher, (unsigned long long)avg_td,
            (unsigned long long)wr_cnt, (unsigned long long)g_iso_mprotect_calls);
    } else if (g_req_iso_mode == 5 || g_req_iso_mode == 6) {
        mmp_stats_t st;
        memset(&st, 0, sizeof(st));
        mmp_read_stats_fast(&st);
        uint64_t tot = st.hit + st.miss;
        uint64_t hr_x100 = tot ? (st.hit * 10000ULL) / tot : 10000ULL;
        uint64_t avg_tbl_b = g_iso_pd_creations ? (g_iso_pd_table_bytes / g_iso_pd_creations) : 0ULL;
        n = snprintf(buf, sizeof(buf),
            "mode=%d workers=%d spawn_cyc=%llu total_reqs=%llu w0=%llu w1=%llu w2=%llu "
            "iso_calls=%llu iso_bytes=%llu avg_setup=%llu avg_sched=%llu avg_cipher=%llu avg_td=%llu "
            "hw_hit=%llu hw_miss=%llu hit_rate_x100=%llu walk_loads=%llu "
            "dom_switch=%llu plb_flush=%llu hw_fault=%llu avg_pd_bytes=%llu\n",
            g_req_iso_mode, ngx_mt_num_workers, (unsigned long long)g_spawn_cycles,
            (unsigned long long)total_reqs,
            (unsigned long long)g_worker_reqs[0], (unsigned long long)g_worker_reqs[1],
            (unsigned long long)g_worker_reqs[2],
            (unsigned long long)calls, (unsigned long long)g_iso_total_bytes,
            (unsigned long long)avg_setup, (unsigned long long)avg_sched,
            (unsigned long long)avg_cipher, (unsigned long long)avg_td,
            (unsigned long long)st.hit, (unsigned long long)st.miss,
            (unsigned long long)hr_x100, (unsigned long long)st.walk_loads,
            (unsigned long long)st.dom_switch, (unsigned long long)st.plb_flush,
            (unsigned long long)st.fault, (unsigned long long)avg_tbl_b);
    } else {
        n = snprintf(buf, sizeof(buf),
            "mode=%d workers=%d spawn_cyc=%llu total_reqs=%llu w0=%llu w1=%llu w2=%llu\n",
            g_req_iso_mode, ngx_mt_num_workers, (unsigned long long)g_spawn_cycles,
            (unsigned long long)total_reqs,
            (unsigned long long)g_worker_reqs[0], (unsigned long long)g_worker_reqs[1],
            (unsigned long long)g_worker_reqs[2]);
    }

    int fd = open("/tmp/nginx_mt_req_stats.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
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
