// SPDX-License-Identifier: MPL-2.0
//! Fine-grained sub-page hardware segment isolation support (8 hardware segment
//! registers + hardware-walked memory segment table spill).
#![allow(unsafe_code)]

use core::arch::asm;

pub const NUM_HW_SEGMENTS: usize = 8;
pub const SEG_TABLE_ENTRY_BYTES: usize = 32;

// Segment permission bits
pub const SEG_PERM_V: u64 = 1 << 0;
pub const SEG_PERM_R: u64 = 1 << 1;
pub const SEG_PERM_W: u64 = 1 << 2;
pub const SEG_PERM_X: u64 = 1 << 3;
pub const SEG_PERM_L: u64 = 1 << 4;

// Control register bits (ssegctl = 0x5C0)
pub const SEG_CTL_EN: u64 = 1 << 0;
pub const SEG_CTL_SUP_EN: u64 = 1 << 1;
pub const SEG_CTL_TBL_EN: u64 = 1 << 2;
pub const SEG_CTL_USER_CFG: u64 = 1 << 4;
pub const SEG_CTL_STRICT_LOCK: u64 = 1 << 5;

// Commands (sseg_cmd = 0x5C4)
pub const SEG_CMD_INSERT: u64 = 1;
pub const SEG_CMD_CLEAR_ALL: u64 = 2;
pub const SEG_CMD_FLUSH_FAULT: u64 = 3;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SegEntry {
    pub base: u64,
    pub length: u64,
    pub perm: u64,
    pub meta: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SegStats {
    pub hit: u64,
    pub miss: u64,
    pub refill: u64,
    pub spill: u64,
    pub fault: u64,
    pub tbl_len: u64,
    pub ctl: u64,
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
pub fn read_ctl() -> u64 {
    csrr!(0x5C0)
}

#[inline]
pub fn write_ctl(val: u64) {
    csrw!(0x5C0, val);
}

#[inline]
pub fn configure_spill_table(phys_base: usize, capacity: usize) {
    csrw!(0x5C1, phys_base as u64);
    csrw!(0x5C2, 0u64);
    csrw!(0x5C3, capacity as u64);
}

#[inline]
pub fn read_table_base() -> u64 {
    csrr!(0x5C1)
}

#[inline]
pub fn read_table_len() -> u64 {
    csrr!(0x5C2)
}

#[inline]
pub fn read_table_cap() -> u64 {
    csrr!(0x5C3)
}

/// Directly program one of the 8 hardware segment registers `[base, length, perm]`.
#[inline]
pub fn set_slot(slot: usize, base: u64, length: u64, perm: u64) -> bool {
    match slot {
        0 => { csrw!(0x5C8, base); csrw!(0x5D0, length); csrw!(0x5D8, perm); true }
        1 => { csrw!(0x5C9, base); csrw!(0x5D1, length); csrw!(0x5D9, perm); true }
        2 => { csrw!(0x5CA, base); csrw!(0x5D2, length); csrw!(0x5DA, perm); true }
        3 => { csrw!(0x5CB, base); csrw!(0x5D3, length); csrw!(0x5DB, perm); true }
        4 => { csrw!(0x5CC, base); csrw!(0x5D4, length); csrw!(0x5DC, perm); true }
        5 => { csrw!(0x5CD, base); csrw!(0x5D5, length); csrw!(0x5DD, perm); true }
        6 => { csrw!(0x5CE, base); csrw!(0x5D6, length); csrw!(0x5DE, perm); true }
        7 => { csrw!(0x5CF, base); csrw!(0x5D7, length); csrw!(0x5DF, perm); true }
        _ => false,
    }
}

/// Read one of the 8 hardware segment registers.
#[inline]
pub fn read_slot(slot: usize) -> Option<SegEntry> {
    let (base, length, perm) = match slot {
        0 => (csrr!(0x5C8), csrr!(0x5D0), csrr!(0x5D8)),
        1 => (csrr!(0x5C9), csrr!(0x5D1), csrr!(0x5D9)),
        2 => (csrr!(0x5CA), csrr!(0x5D2), csrr!(0x5DA)),
        3 => (csrr!(0x5CB), csrr!(0x5D3), csrr!(0x5DB)),
        4 => (csrr!(0x5CC), csrr!(0x5D4), csrr!(0x5DC)),
        5 => (csrr!(0x5CD), csrr!(0x5D5), csrr!(0x5DD)),
        6 => (csrr!(0x5CE), csrr!(0x5D6), csrr!(0x5DE)),
        7 => (csrr!(0x5CF), csrr!(0x5D7), csrr!(0x5DF)),
        _ => return None,
    };
    Some(SegEntry { base, length, perm, meta: 0 })
}

/// Insert a segment into a free hardware slot, automatically spilling an unpinned
/// victim slot to the protected memory segment table if all 8 hardware slots are full.
/// Returns `0` on success, or non-zero fault code (e.g., `7` if spill table is full).
#[inline]
pub fn insert_segment(base: u64, length: u64, perm: u64) -> u64 {
    csrw!(0x5C5, base);
    csrw!(0x5C6, length);
    csrw!(0x5C7, perm);
    csrw!(0x5C4, SEG_CMD_INSERT);
    csrr!(0x5C4)
}

/// Clear all 8 hardware segment registers and reset the spilled memory table count to 0.
#[inline]
pub fn clear_all() {
    csrw!(0x5C4, SEG_CMD_CLEAR_ALL);
}

/// Flush fault status and cached walk-miss fault latch.
#[inline]
pub fn flush_fault() {
    csrw!(0x5C4, SEG_CMD_FLUSH_FAULT);
}

/// Read hardware segment isolation counters and status.
#[inline]
pub fn read_stats() -> SegStats {
    SegStats {
        hit: csrr!(0x5E0),
        miss: csrr!(0x5E1),
        refill: csrr!(0x5E2),
        spill: csrr!(0x5E3),
        fault: csrr!(0x5E4),
        tbl_len: csrr!(0x5C2),
        ctl: csrr!(0x5C0),
    }
}

/// Reset hardware segment isolation performance counters to 0.
#[inline]
pub fn reset_stats() {
    csrw!(0x5E0, 0u64);
    csrw!(0x5E1, 0u64);
    csrw!(0x5E2, 0u64);
    csrw!(0x5E3, 0u64);
    csrw!(0x5E4, 0u64);
}
