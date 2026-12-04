#ifndef _SEC_SCHED_H_
#define _SEC_SCHED_H_

#include <stdint.h>
#include <stddef.h>
#include "seg_iso.h"

/*
 * AtroposV2 Temporal Security Scheduling Interface for Rocket-Chip / LoomOS
 *
 * Implements:
 *   1. Move Semantic (LLC-backed Move Table + per-core MoveCache coherent via dcache_probe)
 *   2. Reentry Control (occupied (entry_id, owner_tid) across preemptions + cooldown)
 *   3. Spectre Mitigation (explicit `btb.flush` instruction + domain-batched scheduling)
 *   4. Non-Return Call Mitigation (S-mode-protected cross-boundary cycle-budget watchdog)
 */

/* Supervisor Custom R/W CSRs (0x5E8..0x5F9) */
#define CSR_SSEC_CTL              0x5E8
#define CSR_SSEC_CMD              0x5E9
#define CSR_SSEC_ARG0             0x5EA
#define CSR_SSEC_ARG1             0x5EB
#define CSR_SSEC_ARG2             0x5EC
#define CSR_SSEC_TBL_BASE         0x5ED
#define CSR_SSEC_CUR_DOMAIN       0x5EE
#define CSR_SSEC_REENTRY_COOLDOWN 0x5EF
#define CSR_SSEC_XCALL_BUDGET     0x5F0
#define CSR_SSEC_BATCH_LIMIT      0x5F1

#define CSR_SSEC_STAT_MOVE_OK        0x5F2
#define CSR_SSEC_STAT_MOVE_CONFLICT  0x5F3
#define CSR_SSEC_STAT_REENTRY_OK     0x5F4
#define CSR_SSEC_STAT_REENTRY_BLOCK  0x5F5
#define CSR_SSEC_STAT_BTB_FLUSH      0x5F6
#define CSR_SSEC_STAT_NONRET_PREEMPT 0x5F7
#define CSR_SSEC_STAT_CACHE_HIT      0x5F8
#define CSR_SSEC_STAT_CACHE_REFILL   0x5F9

/* User Custom CSRs (0x821..0x826; writes gated by USER_CFG, xcall_budget always R/O) */
#define CSR_USEC_CMD              0x821
#define CSR_USEC_ARG0             0x822
#define CSR_USEC_ARG1             0x823
#define CSR_USEC_ARG2             0x824
#define CSR_USEC_CUR_DOMAIN       0x825
#define CSR_USEC_XCALL_BUDGET     0x826

/* User Custom R/O Counters (0xCC8..0xCCF) */
#define CSR_USEC_STAT_MOVE_OK        0xCC8
#define CSR_USEC_STAT_MOVE_CONFLICT  0xCC9
#define CSR_USEC_STAT_REENTRY_OK     0xCCA
#define CSR_USEC_STAT_REENTRY_BLOCK  0xCCB
#define CSR_USEC_STAT_BTB_FLUSH      0xCCC
#define CSR_USEC_STAT_NONRET_PREEMPT 0xCCD
#define CSR_USEC_STAT_CACHE_HIT      0xCCE
#define CSR_USEC_STAT_CACHE_REFILL   0xCCF

/* ssec_ctl bits */
#define SEC_CTL_MOVE_EN        (1ULL << 0)
#define SEC_CTL_REENTRY_EN     (1ULL << 1)
#define SEC_CTL_BATCH_EN       (1ULL << 2)
#define SEC_CTL_NONRET_EN      (1ULL << 3)
#define SEC_CTL_NONRET_TM      (1ULL << 4)
#define SEC_CTL_TBL_EN         (1ULL << 5)
#define SEC_CTL_USER_CFG       (1ULL << 6)
#define SEC_CTL_NONRET_SUP_EN  (1ULL << 7)

/* Commands written to ssec_cmd / usec_cmd */
#define SEC_CMD_NOP            0ULL
#define SEC_CMD_MOVE_CHECK     1ULL
#define SEC_CMD_MOVE_REGISTER  2ULL
#define SEC_CMD_MOVE_RELEASE   3ULL
#define SEC_CMD_MOVE_CLEAR     4ULL
#define SEC_CMD_ENTRY_ENTER    5ULL
#define SEC_CMD_ENTRY_EXIT     6ULL
#define SEC_CMD_ENTRY_CLEAR    7ULL
#define SEC_CMD_XCALL_ENTER    8ULL
#define SEC_CMD_XCALL_EXIT     9ULL
#define SEC_CMD_SCHED_ADMIT    10ULL
#define SEC_CMD_SLOT_CONFIG    11ULL
#define SEC_CMD_SLOT_OBJ       12ULL
#define SEC_CMD_CLEAR_STATUS   13ULL
#define SEC_CMD_RESET_STATS    14ULL
#define SEC_CMD_CACHE_SYNC     15ULL

/* Status bits read from ssec_cmd / usec_cmd */
#define SEC_ST_CONFLICT_MOVE    (1ULL << 0)
#define SEC_ST_CONFLICT_REENTRY (1ULL << 1)
#define SEC_ST_DIFF_DOMAIN      (1ULL << 2)
#define SEC_ST_NONRET_EXPIRED   (1ULL << 3)
#define SEC_ST_TABLE_FULL       (1ULL << 4)
#define SEC_ST_XCALL_ACTIVE     (1ULL << 5)
#define SEC_ST_CACHE_DIRTY      (1ULL << 6)

struct sec_sched_stats {
    uint64_t move_ok;
    uint64_t move_conflict;
    uint64_t reentry_ok;
    uint64_t reentry_block;
    uint64_t btb_flush;
    uint64_t nonret_preempt;
    uint64_t cache_hit;
    uint64_t cache_refill;
};

/* Explicit `btb.flush` custom instruction (0x3400000b: custom-0, funct7=0x1a).
 * Callable in U-mode, S-mode, and M-mode; flushes BTB + BHT + RAS + fetch queue. */
static inline void sec_btb_flush(void) {
    __asm__ __volatile__(".word 0x3400000b" ::: "memory");
}

/* Supervisor / Machine CSR helpers */
static inline void sec_sup_set_ctl(uint64_t v) { _seg_csrw(0x5E8, v); }
static inline uint64_t sec_sup_get_ctl(void) { return _seg_csrr(0x5E8); }
static inline void sec_sup_set_tbl_base(uint64_t pa) { _seg_csrw(0x5ED, pa); }
static inline void sec_sup_set_domain(uint16_t dom) { _seg_csrw(0x5EE, (uint64_t)dom); }
static inline uint64_t sec_sup_get_domain(void) { return _seg_csrr(0x5EE); }
static inline void sec_sup_set_cooldown(uint64_t cyc) { _seg_csrw(0x5EF, cyc); }
static inline uint64_t sec_sup_get_budget(void) { return _seg_csrr(0x5F0); }
static inline void sec_sup_set_batch_limit(uint64_t lim) { _seg_csrw(0x5F1, lim); }
static inline uint64_t sec_sup_get_status(void) { return _seg_csrr(0x5E9); }

static inline uint64_t sec_sup_exec(uint64_t cmd, uint64_t a0, uint64_t a1, uint64_t a2) {
    _seg_csrw(0x5EA, a0);
    _seg_csrw(0x5EB, a1);
    _seg_csrw(0x5EC, a2);
    _seg_csrw(0x5E9, cmd);
    return _seg_csrr(0x5E9);
}

static inline void sec_sup_get_stats(struct sec_sched_stats *st) {
    st->move_ok        = _seg_csrr(0x5F2);
    st->move_conflict  = _seg_csrr(0x5F3);
    st->reentry_ok     = _seg_csrr(0x5F4);
    st->reentry_block  = _seg_csrr(0x5F5);
    st->btb_flush      = _seg_csrr(0x5F6);
    st->nonret_preempt = _seg_csrr(0x5F7);
    st->cache_hit      = _seg_csrr(0x5F8);
    st->cache_refill   = _seg_csrr(0x5F9);
}

/* User CSR helpers (require ssec_ctl.USER_CFG=1 for writes; xcall always S/M-only) */
static inline uint64_t sec_user_exec(uint64_t cmd, uint64_t a0, uint64_t a1, uint64_t a2) {
    _seg_csrw(0x822, a0);
    _seg_csrw(0x823, a1);
    _seg_csrw(0x824, a2);
    _seg_csrw(0x821, cmd);
    return _seg_csrr(0x821);
}

static inline void sec_user_get_stats(struct sec_sched_stats *st) {
    st->move_ok        = _seg_csrr(0xCC8);
    st->move_conflict  = _seg_csrr(0xCC9);
    st->reentry_ok     = _seg_csrr(0xCCA);
    st->reentry_block  = _seg_csrr(0xCCB);
    st->btb_flush      = _seg_csrr(0xCCC);
    st->nonret_preempt = _seg_csrr(0xCCD);
    st->cache_hit      = _seg_csrr(0xCCE);
    st->cache_refill   = _seg_csrr(0xCCF);
}

/* LoomOS SYS_SEC_SCHED (461) syscall interface */
#define SYS_SEC_SCHED           461
#define SEC_OP_SET_CTL          0
#define SEC_OP_EXEC             1
#define SEC_OP_SET_DOMAIN       2
#define SEC_OP_SET_COOLDOWN     3
#define SEC_OP_SET_BATCH_LIMIT  4
#define SEC_OP_GET_STATS        5
#define SEC_OP_RESET_STATS      6
#define SEC_OP_XCALL_ARM        7
#define SEC_OP_XCALL_DISARM     8

struct sec_sched_stats_ext {
    uint64_t move_ok;
    uint64_t move_conflict;
    uint64_t reentry_ok;
    uint64_t reentry_block;
    uint64_t btb_flush;
    uint64_t nonret_preempt;
    uint64_t cache_hit;
    uint64_t cache_refill;
    uint64_t status;
    uint64_t ctl;
    uint64_t budget;
    uint64_t cur_domain;
};

static inline long sec_syscall(uint64_t op, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4) {
    register uint64_t r0 __asm__("a0") = op;
    register uint64_t r1 __asm__("a1") = a1;
    register uint64_t r2 __asm__("a2") = a2;
    register uint64_t r3 __asm__("a3") = a3;
    register uint64_t r4 __asm__("a4") = a4;
    register uint64_t r7 __asm__("a7") = SYS_SEC_SCHED;
    __asm__ __volatile__("ecall"
                         : "+r"(r0)
                         : "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r7)
                         : "memory");
    return (long)r0;
}

static inline long sec_sys_set_ctl(uint64_t ctl) {
    return sec_syscall(SEC_OP_SET_CTL, ctl, 0, 0, 0);
}
static inline long sec_sys_exec(uint64_t cmd, uint64_t a0, uint64_t a1, uint64_t a2) {
    return sec_syscall(SEC_OP_EXEC, cmd, a0, a1, a2);
}
static inline long sec_sys_set_domain(uint16_t dom) {
    return sec_syscall(SEC_OP_SET_DOMAIN, dom, 0, 0, 0);
}
static inline long sec_sys_set_cooldown(uint64_t cyc) {
    return sec_syscall(SEC_OP_SET_COOLDOWN, cyc, 0, 0, 0);
}
static inline long sec_sys_set_batch_limit(uint64_t lim) {
    return sec_syscall(SEC_OP_SET_BATCH_LIMIT, lim, 0, 0, 0);
}
static inline long sec_sys_get_stats(struct sec_sched_stats_ext *st) {
    return sec_syscall(SEC_OP_GET_STATS, (uint64_t)st, 0, 0, 0);
}
static inline long sec_sys_reset_stats(void) {
    return sec_syscall(SEC_OP_RESET_STATS, 0, 0, 0, 0);
}
static inline long sec_sys_xcall_arm(uint64_t budget, uint64_t move_base, uint64_t move_len, uint64_t owner_tid) {
    return sec_syscall(SEC_OP_XCALL_ARM, budget, move_base, move_len, owner_tid);
}
static inline long sec_sys_xcall_disarm(uint64_t move_base, uint64_t move_len) {
    return sec_syscall(SEC_OP_XCALL_DISARM, move_base, move_len, 0, 0);
}

#endif /* _SEC_SCHED_H_ */
