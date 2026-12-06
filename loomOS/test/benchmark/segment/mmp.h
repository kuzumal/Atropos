/*
 * AstroposMMP — Mondrian Memory Protection (MMP) Userspace Interface for Rocket-Chip
 * (Witchel et al., ASPLOS 2002 / SOSP 2005)
 *
 * Hardware specification (enabled exclusively in AstroposMMP / FireSimAstroposMMPConfig):
 *   - 4-byte word granularity permissions via a 4-level compressed radix Permissions Table
 *     (L0: 512GiB, L1: 1GiB, L2: 2MiB, L3: 4KiB, L4 Leaf: 256B = 32 x 64-bit word vectors
 *      covering 32 x 128B = 4KiB with 2-bit permissions per 4-byte word).
 *   - 2-bit permissions: 00=None, 01=R, 10=RW, 11=RWX.
 *   - 32-entry fully-associative PDID-tagged Permissions Lookaside Buffer (PLB):
 *     domain switches do NOT flush the PLB!
 *   - Hardware DCache-backed Permissions Table Walker.
 *
 * Custom instructions (custom-0, opcode 0x0b; U-mode mutating ops gated by smmp_ctl.USER_CFG):
 *   - mmp.switch rs1, rs2 (funct7=0x1d): atomically set PDID=rs1[15:0], PMTB=rs2 (serializing)
 *   - mmp.rdpdid rd       (funct7=0x1e): read active 16-bit PDID
 *   - mmp.flush  rs1      (funct7=0x1f): 0=all, (1<<63)|pdid=domain, else=(cur_pdid, va)
 *
 * User CSRs:
 *   - 0x800 (ummp_ctl), 0x801 (ummp_pdid), 0x802 (ummp_pmtb), 0x803 (ummp_flush)
 *   - 0xCC0..0xCC5 (R/O counters: hit, miss, walk_loads, dom_switch, plb_flush, fault)
 *
 * Minimal LoomOS kernel helper syscall:
 *   - SYS_MMP_CTL = 462 (allocates physically contiguous Permissions Table pool, toggles CTL)
 */

#ifndef ASTROPOS_MMP_H
#define ASTROPOS_MMP_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef __NR_mmp_ctl
#define __NR_mmp_ctl 462
#endif
#ifndef __NR_sched_setaffinity
#define __NR_sched_setaffinity 122
#endif
#ifndef __NR_sched_yield
#define __NR_sched_yield 124
#endif

#define MMP_OP_ALLOC_POOL  0ULL
#define MMP_OP_SET_CTL     1ULL
#define MMP_OP_RESET_STATS 2ULL
#define MMP_OP_GET_STATS   3ULL

#define MMP_CTL_EN         (1ULL << 0)
#define MMP_CTL_SUP_EN     (1ULL << 1)
#define MMP_CTL_EXEC_EN    (1ULL << 2)
#define MMP_CTL_USER_CFG   (1ULL << 3)

#define MMP_PERM_NONE      0ULL
#define MMP_PERM_R         1ULL
#define MMP_PERM_RW        2ULL
#define MMP_PERM_RWX       3ULL

#define MMP_FLUSH_ALL      0ULL
#define MMP_FLUSH_PDID(id) ((1ULL << 63) | ((uint64_t)(id) & 0xFFFFULL))

/* ---------- Raw Custom Instructions & Hardware Counters ---------- */

/* Atomically switch active protection domain (PDID + PMTB physical base); no PLB flush. */
static inline void mmp_switch_raw(uint16_t pdid, uint64_t pmtb_pa) {
    uint64_t id = (uint64_t)pdid;
    __asm__ volatile(".insn r 0x0b, 0, 0x1d, x0, %0, %1" :: "r"(id), "r"(pmtb_pa) : "memory");
}

/* Read current 16-bit PDID. */
static inline uint16_t mmp_rdpdid(void) {
    uint64_t v;
    __asm__ volatile(".insn r 0x0b, 0, 0x1e, %0, x0, x0" : "=r"(v) :: "memory");
    return (uint16_t)v;
}

/* Invalidate PLB entries: 0=all, MMP_FLUSH_PDID(id)=domain, or VA=entry for current PDID. */
static inline void mmp_flush(uint64_t arg) {
    __asm__ volatile(".insn r 0x0b, 0, 0x1f, x0, %0, x0" :: "r"(arg) : "memory");
}

static inline void mmp_flush_va(const void *va) {
    uint64_t a = (uint64_t)(uintptr_t)va;
    __asm__ volatile(".insn r 0x0b, 0, 0x1f, x0, %0, x0" :: "r"(a) : "memory");
}

static inline void mmp_flush_all(void) {
    uint64_t z = 0;
    __asm__ volatile(".insn r 0x0b, 0, 0x1f, x0, %0, x0" :: "r"(z) : "memory");
}

static inline void mmp_flush_pdid(uint16_t pdid) {
    uint64_t a = MMP_FLUSH_PDID(pdid);
    __asm__ volatile(".insn r 0x0b, 0, 0x1f, x0, %0, x0" :: "r"(a) : "memory");
}

/* Direct U-mode R/O hardware counter reads (1 cycle each). */
typedef struct {
    uint64_t hit;
    uint64_t miss;
    uint64_t walk_loads;
    uint64_t dom_switch;
    uint64_t plb_flush;
    uint64_t fault;
    uint64_t ctl;
    uint64_t pdid;
    uint64_t pmtb;
} mmp_stats_t;

static inline void mmp_read_stats_fast(mmp_stats_t *st) {
    __asm__ volatile("csrr %0, 0xCC0" : "=r"(st->hit));
    __asm__ volatile("csrr %0, 0xCC1" : "=r"(st->miss));
    __asm__ volatile("csrr %0, 0xCC2" : "=r"(st->walk_loads));
    __asm__ volatile("csrr %0, 0xCC3" : "=r"(st->dom_switch));
    __asm__ volatile("csrr %0, 0xCC4" : "=r"(st->plb_flush));
    __asm__ volatile("csrr %0, 0xCC5" : "=r"(st->fault));
    __asm__ volatile("csrr %0, 0x800" : "=r"(st->ctl));
    __asm__ volatile("csrr %0, 0x801" : "=r"(st->pdid));
    __asm__ volatile("csrr %0, 0x802" : "=r"(st->pmtb));
}

/* ---------- Minimal LoomOS Syscall Wrappers (SYS_MMP_CTL = 462) ---------- */

typedef struct {
    uint64_t user_va;
    uint64_t phys_pa;
    uint64_t size;
} mmp_pool_info_t;

static inline long mmp_syscall(uint64_t op, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4) {
    register long r_a0 __asm__("a0") = (long)op;
    register long r_a1 __asm__("a1") = (long)a1;
    register long r_a2 __asm__("a2") = (long)a2;
    register long r_a3 __asm__("a3") = (long)a3;
    register long r_a4 __asm__("a4") = (long)a4;
    register long r_a7 __asm__("a7") = __NR_mmp_ctl;
    __asm__ volatile("ecall"
                     : "+r"(r_a0)
                     : "r"(r_a1), "r"(r_a2), "r"(r_a3), "r"(r_a4), "r"(r_a7)
                     : "memory");
    return r_a0;
}

static inline int mmp_set_ctl(uint64_t ctl_bits) {
    return (int)mmp_syscall(MMP_OP_SET_CTL, ctl_bits, 0, 0, 0);
}

static inline int mmp_reset_stats(void) {
    return (int)mmp_syscall(MMP_OP_RESET_STATS, 0, 0, 0, 0);
}

static inline int mmp_get_stats(mmp_stats_t *st) {
    return (int)mmp_syscall(MMP_OP_GET_STATS, (uint64_t)(uintptr_t)st, 0, 0, 0);
}

/* Pin calling thread to CPU 0 so per-hart MMP CSRs/PLB stay consistent on SMP. */
static inline void mmp_pin_cpu0(void) {
    uint64_t mask = 1ULL;
    register long a0 __asm__("a0") = 0;
    register long a1 __asm__("a1") = (long)sizeof(mask);
    register long a2 __asm__("a2") = (long)(uintptr_t)&mask;
    register long a7 __asm__("a7") = __NR_sched_setaffinity;
    __asm__ volatile("ecall" : "+r"(a0) : "r"(a1), "r"(a2), "r"(a7) : "memory");
    for (int i = 0; i < 4; i++) {
        register long y0 __asm__("a0") = 0;
        register long y7 __asm__("a7") = __NR_sched_yield;
        __asm__ volatile("ecall" : "+r"(y0) : "r"(y7) : "memory");
    }
}

/* ---------- Userspace Compressed Radix Permissions Table Builder ---------- */

typedef struct {
    uint8_t *base_va;
    uint64_t base_pa;
    size_t   size;
    size_t   used;
} mmp_pool_t;

typedef struct {
    uint16_t    pdid;
    uint64_t   *l0_va;
    uint64_t    l0_pa;
    mmp_pool_t *pool;
} mmp_domain_t;

static inline uint64_t mmp_entry_uniform(uint64_t perm) {
    return (perm & 3ULL) << 2; /* type = 00 */
}

static inline uint64_t mmp_entry_ptr(uint64_t child_pa) {
    return (child_pa & ~0xFFULL) | 1ULL; /* type = 01 */
}

static inline uint64_t mmp_leaf_word_fill(uint64_t perm) {
    uint64_t p = perm & 3ULL;
    /* Replicate 2-bit pattern across all 32 words */
    return p * 0x5555555555555555ULL;
}

static inline int mmp_pool_init(mmp_pool_t *pool, size_t size_bytes) {
    mmp_pool_info_t info;
    if (size_bytes < 65536) size_bytes = 65536;
    if (mmp_syscall(MMP_OP_ALLOC_POOL, (uint64_t)size_bytes, (uint64_t)(uintptr_t)&info, 0, 0) != 0) {
        return -1;
    }
    pool->base_va = (uint8_t *)(uintptr_t)info.user_va;
    pool->base_pa = info.phys_pa;
    pool->size    = (size_t)info.size;
    pool->used    = 0;
    /* Touch every page once so LoomOS demand-pages the shared contiguous VMO */
    for (size_t off = 0; off < pool->size; off += 4096) {
        pool->base_va[off] = 0;
    }
    return 0;
}

static inline void *mmp_pool_alloc(mmp_pool_t *pool, size_t bytes, size_t align, uint64_t *out_pa) {
    size_t off = (pool->used + (align - 1)) & ~(align - 1);
    if (off + bytes > pool->size) return NULL;
    pool->used = off + bytes;
    void *va = (void *)(pool->base_va + off);
    if (out_pa) *out_pa = pool->base_pa + (uint64_t)off;
    return va;
}

static inline uint64_t *mmp_pa_to_va(mmp_pool_t *pool, uint64_t pa) {
    return (uint64_t *)(pool->base_va + (size_t)(pa - pool->base_pa));
}

/* Create a new protection domain with uniform default permission across full 48-bit VA space. */
static inline int mmp_domain_init(mmp_domain_t *dom, mmp_pool_t *pool, uint16_t pdid, uint64_t default_perm) {
    uint64_t l0_pa = 0;
    uint64_t *l0 = (uint64_t *)mmp_pool_alloc(pool, 4096, 4096, &l0_pa);
    if (!l0) return -1;
    uint64_t fill = mmp_entry_uniform(default_perm);
    for (int i = 0; i < 512; i++) l0[i] = fill;
    dom->pdid  = pdid;
    dom->l0_va = l0;
    dom->l0_pa = l0_pa;
    dom->pool  = pool;
    __asm__ volatile("fence rw, rw" ::: "memory");
    return 0;
}

/* Switch hardware active domain to `dom` in 1 instruction (zero PLB flush). */
static inline void mmp_switch(const mmp_domain_t *dom) {
    mmp_switch_raw(dom->pdid, dom->l0_pa);
}

/* Split an internal radix entry (if currently compressed uniform) into a 4KiB child table. */
static inline uint64_t *mmp_ensure_table(mmp_pool_t *pool, uint64_t *slot) {
    uint64_t ent = *slot;
    if ((ent & 3ULL) == 1ULL) {
        return mmp_pa_to_va(pool, ent & ~0xFFFULL);
    }
    uint64_t old_perm = (ent >> 2) & 3ULL;
    uint64_t child_pa = 0;
    uint64_t *child = (uint64_t *)mmp_pool_alloc(pool, 4096, 4096, &child_pa);
    if (!child) return NULL;
    uint64_t fill = mmp_entry_uniform(old_perm);
    for (int i = 0; i < 512; i++) child[i] = fill;
    *slot = mmp_entry_ptr(child_pa);
    return child;
}

/* Split an L3 (4KiB) entry into a 256-byte L4 leaf table (32 x 64-bit word-perm vectors). */
static inline uint64_t *mmp_ensure_leaf(mmp_pool_t *pool, uint64_t *l3_slot) {
    uint64_t ent = *l3_slot;
    if ((ent & 3ULL) == 1ULL) {
        return mmp_pa_to_va(pool, ent & ~0xFFULL);
    }
    uint64_t old_perm = (ent >> 2) & 3ULL;
    uint64_t leaf_pa = 0;
    uint64_t *leaf = (uint64_t *)mmp_pool_alloc(pool, 256, 256, &leaf_pa);
    if (!leaf) return NULL;
    uint64_t fill = mmp_leaf_word_fill(old_perm);
    for (int i = 0; i < 32; i++) leaf[i] = fill;
    *l3_slot = mmp_entry_ptr(leaf_pa);
    return leaf;
}

/*
 * Set 2-bit permission `perm` on byte range [addr, addr + len) at 4-byte word granularity!
 * Automatically uses compressed 4KiB entries for full aligned pages and 4-byte word leaf
 * entries for sub-page ranges (e.g., individual structs, keys, or buffers).
 */
static inline int mmp_set_perm(mmp_domain_t *dom, const void *addr, size_t len, uint64_t perm) {
    if (len == 0) return 0;
    uint64_t start = ((uint64_t)(uintptr_t)addr) & ~3ULL;
    uint64_t end   = (((uint64_t)(uintptr_t)addr + (uint64_t)len) + 3ULL) & ~3ULL;
    uint64_t cur   = start;

    while (cur < end) {
        uint64_t i0 = (cur >> 39) & 0x1FFULL;
        uint64_t i1 = (cur >> 30) & 0x1FFULL;
        uint64_t i2 = (cur >> 21) & 0x1FFULL;
        uint64_t i3 = (cur >> 12) & 0x1FFULL;

        uint64_t *l1 = mmp_ensure_table(dom->pool, &dom->l0_va[i0]);
        if (!l1) return -1;
        uint64_t *l2 = mmp_ensure_table(dom->pool, &l1[i1]);
        if (!l2) return -1;

        /* Full 2MiB super-block fast path: keep compressed uniform L2 entry! */
        if ((cur & 0x1FFFFFULL) == 0 && (end - cur) >= 0x200000ULL) {
            l2[i2] = mmp_entry_uniform(perm);
            cur += 0x200000ULL;
            continue;
        }

        uint64_t *l3 = mmp_ensure_table(dom->pool, &l2[i2]);
        if (!l3) return -1;

        /* Full 4KiB page fast path: keep compressed uniform L3 entry! */
        if ((cur & 0xFFFULL) == 0 && (end - cur) >= 4096ULL) {
            l3[i3] = mmp_entry_uniform(perm);
            cur += 4096ULL;
            continue;
        }

        /* Sub-page 4-byte word granularity via 256B leaf table */
        uint64_t *leaf = mmp_ensure_leaf(dom->pool, &l3[i3]);
        if (!leaf) return -1;

        uint64_t page_end = (cur & ~0xFFFULL) + 4096ULL;
        uint64_t chunk_end = (end < page_end) ? end : page_end;
        while (cur < chunk_end) {
            uint64_t blk = (cur >> 7) & 0x1FULL; /* 128B block index 0..31 */
            uint64_t w   = (cur >> 2) & 0x1FULL; /* 4B word index 0..31 */
            if (w == 0 && (chunk_end - cur) >= 128ULL) {
                leaf[blk] = mmp_leaf_word_fill(perm);
                cur += 128ULL;
            } else {
                uint64_t mask = ~(3ULL << (2ULL * w));
                leaf[blk] = (leaf[blk] & mask) | ((perm & 3ULL) << (2ULL * w));
                cur += 4ULL;
            }
        }
    }
    __asm__ volatile("fence rw, rw" ::: "memory");
    return 0;
}

#ifdef __cplusplus
}
#endif

#endif /* ASTROPOS_MMP_H */
