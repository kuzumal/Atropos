// SPDX-License-Identifier: MPL-2.0
//! AtroposV2 Temporal Security Scheduling Unit (`SecSchedUnit`) CSR driver.
//!
//! Hardware CSRs (Supervisor custom R/W 0x5E8..0x5F9):
//!   - LLC-backed Move Table + per-core MoveCache (coherent via dcache_probe)
//!   - LLC-backed Reentry Table + per-core ReentryCache (occupied owner + cooldown)
//!   - Explicit `btb.flush` counter + domain-batched ThreadManager scheduling
//!   - S-mode-protected cross-boundary cycle-budget watchdog (`xcall_budget`)
#![allow(unsafe_code)]

use core::arch::asm;

pub const SEC_CTL_MOVE_EN: u64       = 1 << 0;
pub const SEC_CTL_REENTRY_EN: u64    = 1 << 1;
pub const SEC_CTL_BATCH_EN: u64      = 1 << 2;
pub const SEC_CTL_NONRET_EN: u64     = 1 << 3;
pub const SEC_CTL_NONRET_TM: u64     = 1 << 4;
pub const SEC_CTL_TBL_EN: u64        = 1 << 5;
pub const SEC_CTL_USER_CFG: u64      = 1 << 6;
pub const SEC_CTL_NONRET_SUP_EN: u64 = 1 << 7;

pub const SEC_CMD_MOVE_CHECK: u64    = 1;
pub const SEC_CMD_MOVE_REGISTER: u64 = 2;
pub const SEC_CMD_MOVE_RELEASE: u64  = 3;
pub const SEC_CMD_MOVE_CLEAR: u64    = 4;
pub const SEC_CMD_ENTRY_ENTER: u64   = 5;
pub const SEC_CMD_ENTRY_EXIT: u64    = 6;
pub const SEC_CMD_ENTRY_CLEAR: u64   = 7;
pub const SEC_CMD_XCALL_ENTER: u64   = 8;
pub const SEC_CMD_XCALL_EXIT: u64    = 9;
pub const SEC_CMD_SCHED_ADMIT: u64   = 10;
pub const SEC_CMD_SLOT_CONFIG: u64   = 11;
pub const SEC_CMD_SLOT_OBJ: u64      = 12;
pub const SEC_CMD_CLEAR_STATUS: u64  = 13;
pub const SEC_CMD_RESET_STATS: u64   = 14;
pub const SEC_CMD_CACHE_SYNC: u64    = 15;

pub const SEC_ST_CONFLICT_MOVE: u64    = 1 << 0;
pub const SEC_ST_CONFLICT_REENTRY: u64 = 1 << 1;
pub const SEC_ST_DIFF_DOMAIN: u64      = 1 << 2;
pub const SEC_ST_NONRET_EXPIRED: u64   = 1 << 3;
pub const SEC_ST_TABLE_FULL: u64       = 1 << 4;
pub const SEC_ST_XCALL_ACTIVE: u64     = 1 << 5;
pub const SEC_ST_CACHE_DIRTY: u64      = 1 << 6;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SecSchedStats {
    pub move_ok: u64,
    pub move_conflict: u64,
    pub reentry_ok: u64,
    pub reentry_block: u64,
    pub btb_flush: u64,
    pub nonret_preempt: u64,
    pub cache_hit: u64,
    pub cache_refill: u64,
    pub status: u64,
    pub ctl: u64,
    pub budget: u64,
    pub cur_domain: u64,
}

macro_rules! csrr {
    ($csr:literal) => {{
        let val: u64;
        unsafe {
            asm!(concat!("csrr {}, ", stringify!($csr)), out(reg) val, options(nomem, nostack));
        }
        val
    }};
}

macro_rules! csrw {
    ($csr:literal, $val:expr) => {{
        let v: u64 = $val;
        unsafe {
            asm!(concat!("csrw ", stringify!($csr), ", {}"), in(reg) v, options(nostack));
        }
    }};
}

#[inline]
pub fn read_ctl() -> u64 { csrr!(0x5E8) }

#[inline]
pub fn write_ctl(val: u64) { csrw!(0x5E8, val); }

#[inline]
pub fn read_status() -> u64 { csrr!(0x5E9) }

#[inline]
pub fn read_tbl_base() -> u64 { csrr!(0x5ED) }

#[inline]
pub fn write_tbl_base(phys_base: usize) { csrw!(0x5ED, phys_base as u64); }

#[inline]
pub fn write_domain(dom: u64) { csrw!(0x5EE, dom); }

#[inline]
pub fn read_domain() -> u64 { csrr!(0x5EE) }

#[inline]
pub fn write_cooldown(cyc: u64) { csrw!(0x5EF, cyc); }

#[inline]
pub fn read_budget() -> u64 { csrr!(0x5F0) }

#[inline]
pub fn write_batch_limit(lim: u64) { csrw!(0x5F1, lim); }

#[inline]
pub fn exec_cmd(cmd: u64, a0: u64, a1: u64, a2: u64) -> u64 {
    csrw!(0x5EA, a0);
    csrw!(0x5EB, a1);
    csrw!(0x5EC, a2);
    csrw!(0x5E9, cmd);
    csrr!(0x5E9)
}

#[inline]
pub fn read_stats() -> SecSchedStats {
    SecSchedStats {
        move_ok: csrr!(0x5F2),
        move_conflict: csrr!(0x5F3),
        reentry_ok: csrr!(0x5F4),
        reentry_block: csrr!(0x5F5),
        btb_flush: csrr!(0x5F6),
        nonret_preempt: csrr!(0x5F7),
        cache_hit: csrr!(0x5F8),
        cache_refill: csrr!(0x5F9),
        status: csrr!(0x5E9),
        ctl: csrr!(0x5E8),
        budget: csrr!(0x5F0),
        cur_domain: csrr!(0x5EE),
    }
}

#[inline]
pub fn reset_stats() {
    let _ = exec_cmd(SEC_CMD_RESET_STATS, 0, 0, 0);
}
