#ifndef _SEG_ISO_H_
#define _SEG_ISO_H_

#include <stdint.h>
#include <stddef.h>

/*
 * Fine-Grained Sub-Page Segment Isolation Interface for Rocket-Chip / LoomOS
 *
 * Hardware provides 8 segment registers [base, length, permission] checked at
 * byte granularity on virtual addresses, backed by a protected physical memory
 * segment table when a thread's working set overflows the 8 hardware slots.
 */

/* Supervisor Custom R/W CSRs (0x5C0 - 0x5E4) */
#define CSR_SSEGCTL          0x5C0
#define CSR_SSEGTBL_BASE     0x5C1
#define CSR_SSEGTBL_LEN      0x5C2
#define CSR_SSEGTBL_CAP      0x5C3
#define CSR_SSEG_CMD         0x5C4
#define CSR_SSEG_STAGE_BASE  0x5C5
#define CSR_SSEG_STAGE_LEN   0x5C6
#define CSR_SSEG_STAGE_PERM  0x5C7
#define CSR_SSEGBASE0        0x5C8
#define CSR_SSEGLEN0         0x5D0
#define CSR_SSEGPERM0        0x5D8
#define CSR_SSEG_STAT_HIT    0x5E0
#define CSR_SSEG_STAT_MISS   0x5E1
#define CSR_SSEG_STAT_REFILL 0x5E2
#define CSR_SSEG_STAT_SPILL  0x5E3
#define CSR_SSEG_STAT_FAULT  0x5E4

/* User Custom R/W CSRs (0x800 - 0x81F; writable in U-mode when USER_CFG=1) */
#define CSR_USEGCTL          0x800
#define CSR_USEG_CMD         0x804
#define CSR_USEG_STAGE_BASE  0x805
#define CSR_USEG_STAGE_LEN   0x806
#define CSR_USEG_STAGE_PERM  0x807
#define CSR_USEGBASE0        0x808
#define CSR_USEGLEN0         0x810
#define CSR_USEGPERM0        0x818

/* User Custom R/O Performance Counter CSRs (0xCC0 - 0xCC4) */
#define CSR_USEG_STAT_HIT    0xCC0
#define CSR_USEG_STAT_MISS   0xCC1
#define CSR_USEG_STAT_REFILL 0xCC2
#define CSR_USEG_STAT_SPILL  0xCC3
#define CSR_USEG_STAT_FAULT  0xCC4

#define SEG_NUM_HW_SLOTS     8

/* Segment permission flags */
#define SEG_PERM_V           (1ULL << 0) /* Valid */
#define SEG_PERM_R           (1ULL << 1) /* Read */
#define SEG_PERM_W           (1ULL << 2) /* Write */
#define SEG_PERM_X           (1ULL << 3) /* Execute */
#define SEG_PERM_L           (1ULL << 4) /* Lock / pin in HW slot (do not evict) */

#define SEG_PERM_RO          (SEG_PERM_V | SEG_PERM_R)
#define SEG_PERM_RW          (SEG_PERM_V | SEG_PERM_R | SEG_PERM_W)
#define SEG_PERM_RX          (SEG_PERM_V | SEG_PERM_R | SEG_PERM_X)
#define SEG_PERM_RWX         (SEG_PERM_V | SEG_PERM_R | SEG_PERM_W | SEG_PERM_X)

/* Control register (ssegctl / usegctl) bits */
#define SEG_CTL_EN           (1ULL << 0) /* Enforce in U-mode */
#define SEG_CTL_SUP_EN       (1ULL << 1) /* Also enforce in S-mode */
#define SEG_CTL_TBL_EN       (1ULL << 2) /* Enable memory segment table spill/walk */
#define SEG_CTL_USER_CFG     (1ULL << 4) /* Allow U-mode direct writes to useg* CSRs */
#define SEG_CTL_STRICT_LOCK  (1ULL << 5) /* Prevent U-mode from modifying usegctl.EN */

#define SEG_CTL_FAULT_SHIFT  16
#define SEG_CTL_FAULT_MASK   (0xFFULL << SEG_CTL_FAULT_SHIFT)
#define SEG_CTL_GET_FAULT(ctl) (((ctl) >> SEG_CTL_FAULT_SHIFT) & 0xFFULL)

/* Commands for sseg_cmd / useg_cmd */
#define SEG_CMD_NOP          0ULL
#define SEG_CMD_INSERT       1ULL /* Allocate free HW slot, or spill victim to memory table */
#define SEG_CMD_CLEAR_ALL    2ULL /* Clear all 8 HW slots and reset tbl_len = 0 */
#define SEG_CMD_FLUSH_FAULT  3ULL /* Clear fault code & walk-miss fault latch */

/* Fault codes in ssegctl[23:16] */
#define SEG_FAULT_NONE       0
#define SEG_FAULT_LOAD_MISS  1
#define SEG_FAULT_STORE_MISS 2
#define SEG_FAULT_EXEC_MISS  3
#define SEG_FAULT_LOAD_PERM  4
#define SEG_FAULT_STORE_PERM 5
#define SEG_FAULT_EXEC_PERM  6
#define SEG_FAULT_TABLE_FULL 7

/* Memory segment table entry layout (32 bytes, naturally cache-line aligned) */
struct seg_table_entry {
    uint64_t base;
    uint64_t length;
    uint64_t perm;
    uint64_t meta;
} __attribute__((aligned(32)));

struct seg_stats {
    uint64_t hit;
    uint64_t miss;
    uint64_t refill;
    uint64_t spill;
    uint64_t fault;
    uint64_t tbl_len;
    uint64_t ctl;
};

/* LoomOS syscall interface (available even when USER_CFG=0) */
#define SYS_SEG_CTL          460
#define SEG_OP_SET_SLOT      0
#define SEG_OP_INSERT        1
#define SEG_OP_CLEAR_ALL     2
#define SEG_OP_SET_ENABLE    3
#define SEG_OP_GET_STATS     4
#define SEG_OP_READ_SLOT     5
#define SEG_OP_RESET_STATS   6

#define _seg_csrr(csr) ({ \
    uint64_t _v; \
    __asm__ __volatile__("csrr %0, " #csr : "=r"(_v) :: "memory"); \
    _v; \
})

#define _seg_csrw(csr, val) do { \
    uint64_t _v = (uint64_t)(val); \
    __asm__ __volatile__("csrw " #csr ", %0" :: "r"(_v) : "memory"); \
} while (0)

/* --------------------------------------------------------------------------
 * Direct User-Mode CSR Interface (requires USER_CFG=1 for writes; reads always ok)
 * -------------------------------------------------------------------------- */
static inline void seg_user_set_slot(unsigned slot, uint64_t base, uint64_t len, uint64_t perm) {
    switch (slot) {
        case 0: _seg_csrw(0x808, base); _seg_csrw(0x810, len); _seg_csrw(0x818, perm); break;
        case 1: _seg_csrw(0x809, base); _seg_csrw(0x811, len); _seg_csrw(0x819, perm); break;
        case 2: _seg_csrw(0x80A, base); _seg_csrw(0x812, len); _seg_csrw(0x81A, perm); break;
        case 3: _seg_csrw(0x80B, base); _seg_csrw(0x813, len); _seg_csrw(0x81B, perm); break;
        case 4: _seg_csrw(0x80C, base); _seg_csrw(0x814, len); _seg_csrw(0x81C, perm); break;
        case 5: _seg_csrw(0x80D, base); _seg_csrw(0x815, len); _seg_csrw(0x81D, perm); break;
        case 6: _seg_csrw(0x80E, base); _seg_csrw(0x816, len); _seg_csrw(0x81E, perm); break;
        case 7: _seg_csrw(0x80F, base); _seg_csrw(0x817, len); _seg_csrw(0x81F, perm); break;
        default: break;
    }
}

static inline void seg_user_read_slot(unsigned slot, uint64_t *base, uint64_t *len, uint64_t *perm) {
    uint64_t b = 0, l = 0, p = 0;
    switch (slot) {
        case 0: b = _seg_csrr(0x808); l = _seg_csrr(0x810); p = _seg_csrr(0x818); break;
        case 1: b = _seg_csrr(0x809); l = _seg_csrr(0x811); p = _seg_csrr(0x819); break;
        case 2: b = _seg_csrr(0x80A); l = _seg_csrr(0x812); p = _seg_csrr(0x81A); break;
        case 3: b = _seg_csrr(0x80B); l = _seg_csrr(0x813); p = _seg_csrr(0x81B); break;
        case 4: b = _seg_csrr(0x80C); l = _seg_csrr(0x814); p = _seg_csrr(0x81C); break;
        case 5: b = _seg_csrr(0x80D); l = _seg_csrr(0x815); p = _seg_csrr(0x81D); break;
        case 6: b = _seg_csrr(0x80E); l = _seg_csrr(0x816); p = _seg_csrr(0x81E); break;
        case 7: b = _seg_csrr(0x80F); l = _seg_csrr(0x817); p = _seg_csrr(0x81F); break;
        default: break;
    }
    if (base) *base = b;
    if (len)  *len  = l;
    if (perm) *perm = p;
}

static inline uint64_t seg_user_insert(uint64_t base, uint64_t len, uint64_t perm) {
    _seg_csrw(0x805, base);
    _seg_csrw(0x806, len);
    _seg_csrw(0x807, perm);
    _seg_csrw(0x804, SEG_CMD_INSERT);
    return _seg_csrr(0x804);
}

static inline void seg_user_clear_all(void) {
    _seg_csrw(0x804, SEG_CMD_CLEAR_ALL);
}

static inline uint64_t seg_user_get_ctl(void) {
    return _seg_csrr(0x800);
}

static inline void seg_user_set_en(int enable) {
    uint64_t ctl = _seg_csrr(0x800);
    if (enable) ctl |= SEG_CTL_EN;
    else ctl &= ~SEG_CTL_EN;
    _seg_csrw(0x800, ctl);
}

static inline void seg_user_get_stats(struct seg_stats *st) {
    st->hit     = _seg_csrr(0xCC0);
    st->miss    = _seg_csrr(0xCC1);
    st->refill  = _seg_csrr(0xCC2);
    st->spill   = _seg_csrr(0xCC3);
    st->fault   = _seg_csrr(0xCC4);
    st->tbl_len = 0;
    st->ctl     = _seg_csrr(0x800);
}

/* --------------------------------------------------------------------------
 * Supervisor / Machine Direct CSR Interface
 * -------------------------------------------------------------------------- */
static inline void seg_sup_set_table(uint64_t phys_base, uint64_t cap) {
    _seg_csrw(0x5C1, phys_base);
    _seg_csrw(0x5C2, 0);
    _seg_csrw(0x5C3, cap);
}

static inline uint64_t seg_sup_get_tbl_len(void) { return _seg_csrr(0x5C2); }
static inline void seg_sup_set_ctl(uint64_t ctl) { _seg_csrw(0x5C0, ctl); }
static inline uint64_t seg_sup_get_ctl(void) { return _seg_csrr(0x5C0); }

static inline void seg_sup_set_slot(unsigned slot, uint64_t base, uint64_t len, uint64_t perm) {
    switch (slot) {
        case 0: _seg_csrw(0x5C8, base); _seg_csrw(0x5D0, len); _seg_csrw(0x5D8, perm); break;
        case 1: _seg_csrw(0x5C9, base); _seg_csrw(0x5D1, len); _seg_csrw(0x5D9, perm); break;
        case 2: _seg_csrw(0x5CA, base); _seg_csrw(0x5D2, len); _seg_csrw(0x5DA, perm); break;
        case 3: _seg_csrw(0x5CB, base); _seg_csrw(0x5D3, len); _seg_csrw(0x5DB, perm); break;
        case 4: _seg_csrw(0x5CC, base); _seg_csrw(0x5D4, len); _seg_csrw(0x5DC, perm); break;
        case 5: _seg_csrw(0x5CD, base); _seg_csrw(0x5D5, len); _seg_csrw(0x5DD, perm); break;
        case 6: _seg_csrw(0x5CE, base); _seg_csrw(0x5D6, len); _seg_csrw(0x5DE, perm); break;
        case 7: _seg_csrw(0x5CF, base); _seg_csrw(0x5D7, len); _seg_csrw(0x5DF, perm); break;
        default: break;
    }
}

static inline uint64_t seg_sup_insert(uint64_t base, uint64_t len, uint64_t perm) {
    _seg_csrw(0x5C5, base);
    _seg_csrw(0x5C6, len);
    _seg_csrw(0x5C7, perm);
    _seg_csrw(0x5C4, SEG_CMD_INSERT);
    return _seg_csrr(0x5C4);
}

static inline void seg_sup_clear_all(void) {
    _seg_csrw(0x5C4, SEG_CMD_CLEAR_ALL);
}

static inline void seg_sup_get_stats(struct seg_stats *st) {
    st->hit     = _seg_csrr(0x5E0);
    st->miss    = _seg_csrr(0x5E1);
    st->refill  = _seg_csrr(0x5E2);
    st->spill   = _seg_csrr(0x5E3);
    st->fault   = _seg_csrr(0x5E4);
    st->tbl_len = _seg_csrr(0x5C2);
    st->ctl     = _seg_csrr(0x5C0);
}

/* --------------------------------------------------------------------------
 * LoomOS User-Space Syscall Interface (works with USER_CFG=0, strict OS isolation)
 * -------------------------------------------------------------------------- */
static inline long seg_syscall(uint64_t op, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4) {
    register uint64_t r0 __asm__("a0") = op;
    register uint64_t r1 __asm__("a1") = a1;
    register uint64_t r2 __asm__("a2") = a2;
    register uint64_t r3 __asm__("a3") = a3;
    register uint64_t r4 __asm__("a4") = a4;
    register uint64_t r7 __asm__("a7") = SYS_SEG_CTL;
    __asm__ __volatile__("ecall"
                         : "+r"(r0)
                         : "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r7)
                         : "memory");
    return (long)r0;
}

static inline long seg_sys_set_slot(unsigned slot, uint64_t base, uint64_t len, uint64_t perm) {
    return seg_syscall(SEG_OP_SET_SLOT, slot, base, len, perm);
}

static inline long seg_sys_insert(uint64_t base, uint64_t len, uint64_t perm) {
    return seg_syscall(SEG_OP_INSERT, base, len, perm, 0);
}

static inline long seg_sys_clear_all(void) {
    return seg_syscall(SEG_OP_CLEAR_ALL, 0, 0, 0, 0);
}

static inline long seg_sys_set_enable(uint64_t ctl_flags) {
    return seg_syscall(SEG_OP_SET_ENABLE, ctl_flags, 0, 0, 0);
}

static inline long seg_sys_get_stats(struct seg_stats *st) {
    return seg_syscall(SEG_OP_GET_STATS, (uint64_t)st, 0, 0, 0);
}

static inline long seg_sys_read_slot(unsigned slot, struct seg_table_entry *out) {
    return seg_syscall(SEG_OP_READ_SLOT, slot, (uint64_t)out, 0, 0);
}

static inline long seg_sys_reset_stats(void) {
    return seg_syscall(SEG_OP_RESET_STATS, 0, 0, 0, 0);
}

/* Pin current thread (and future children) to CPU 0 so per-hart SegmentUnit CSRs
 * and performance counters stay consistent on SMP systems without context-switch hooks.
 * Note: Threadlet LoomOS disables supervisor timer interrupts (disable_timer_intr),
 * so use SYS_sched_yield (124) rather than nanosleep. */
static inline void seg_pin_cpu0(void) {
    uint64_t mask = 1ULL;
    {
        register uint64_t r0 __asm__("a0") = 0;
        register uint64_t r1 __asm__("a1") = sizeof(mask);
        register uint64_t r2 __asm__("a2") = (uint64_t)(uintptr_t)&mask;
        register uint64_t r7 __asm__("a7") = 122; /* SYS_sched_setaffinity */
        __asm__ __volatile__("ecall" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r7) : "memory");
    }
    {
        register uint64_t r0 __asm__("a0") = 0;
        register uint64_t r7 __asm__("a7") = 124; /* SYS_sched_yield */
        __asm__ __volatile__("ecall" : "+r"(r0) : "r"(r7) : "memory");
    }
}

#endif /* _SEG_ISO_H_ */
