// SPDX-License-Identifier: MPL-2.0
//! Syscall `SYS_SEG_CTL (460)` for configuring fine-grained sub-page hardware
//! segment isolation (8 hardware segment registers + protected memory segment
//! table spill).

use super::SyscallReturn;
use crate::prelude::*;

const SEG_OP_SET_SLOT: u64 = 0;
const SEG_OP_INSERT: u64 = 1;
const SEG_OP_CLEAR_ALL: u64 = 2;
const SEG_OP_SET_ENABLE: u64 = 3;
const SEG_OP_GET_STATS: u64 = 4;
const SEG_OP_READ_SLOT: u64 = 5;
const SEG_OP_RESET_STATS: u64 = 6;

#[derive(Debug, Default, Clone, Copy, Pod)]
#[repr(C)]
struct UserSegStats {
    hit: u64,
    miss: u64,
    refill: u64,
    spill: u64,
    fault: u64,
    tbl_len: u64,
    ctl: u64,
}

#[derive(Debug, Default, Clone, Copy, Pod)]
#[repr(C)]
struct UserSegEntry {
    base: u64,
    length: u64,
    perm: u64,
    meta: u64,
}

#[cfg(target_arch = "riscv64")]
mod hw {
    use ostd::arch::riscv::segment;
    use ostd::mm::{Frame, FrameAllocOptions, PAGE_SIZE};
    use spin::Once;

    // Protected physical frame holding up to 128 x 32-byte spilled segment entries.
    // Never mapped into user address spaces so user code cannot forge entries.
    static SPILL_TABLE_FRAME: Once<Frame<()>> = Once::new();

    pub fn ensure_spill_table() {
        let frame = SPILL_TABLE_FRAME.call_once(|| {
            let f = FrameAllocOptions::new()
                .zeroed(true)
                .alloc_frame()
                .expect("failed to allocate segment spill table frame");
            let cap = PAGE_SIZE / segment::SEG_TABLE_ENTRY_BYTES;
            segment::configure_spill_table(f.start_paddr(), cap);
            f
        });
        if segment::read_table_base() == 0 {
            let cap = PAGE_SIZE / segment::SEG_TABLE_ENTRY_BYTES;
            segment::configure_spill_table(frame.start_paddr(), cap);
        }
    }
}

pub fn sys_seg_ctl(
    op: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    ctx: &Context,
) -> Result<SyscallReturn> {
    #[cfg(not(target_arch = "riscv64"))]
    {
        let _ = (op, a1, a2, a3, a4, ctx);
        return_errno_with_message!(Errno::ENOSYS, "segment isolation is RISC-V only");
    }

    #[cfg(target_arch = "riscv64")]
    {
        use ostd::arch::riscv::segment;

        hw::ensure_spill_table();

        match op {
            SEG_OP_SET_SLOT => {
                let slot = a1 as usize;
                if slot >= segment::NUM_HW_SEGMENTS {
                    return_errno_with_message!(Errno::EINVAL, "invalid segment slot");
                }
                let perm = a4 & 0x1F;
                segment::set_slot(slot, a2, a3, perm);
                Ok(SyscallReturn::Return(0))
            }
            SEG_OP_INSERT => {
                let perm = a3 & 0x1F;
                let status = segment::insert_segment(a1, a2, perm);
                if status != 0 {
                    return_errno_with_message!(Errno::ENOSPC, "segment spill table full");
                }
                Ok(SyscallReturn::Return(0))
            }
            SEG_OP_CLEAR_ALL => {
                segment::clear_all();
                Ok(SyscallReturn::Return(0))
            }
            SEG_OP_SET_ENABLE => {
                // Allow user to toggle EN, TBL_EN, and optionally USER_CFG / STRICT_LOCK;
                // never allow user syscall to enable SUP_EN.
                let allowed_mask = segment::SEG_CTL_EN
                    | segment::SEG_CTL_TBL_EN
                    | segment::SEG_CTL_USER_CFG
                    | segment::SEG_CTL_STRICT_LOCK;
                let cur = segment::read_ctl() & !allowed_mask;
                segment::write_ctl(cur | (a1 & allowed_mask));
                Ok(SyscallReturn::Return(0))
            }
            SEG_OP_GET_STATS => {
                let st = segment::read_stats();
                let out = UserSegStats {
                    hit: st.hit,
                    miss: st.miss,
                    refill: st.refill,
                    spill: st.spill,
                    fault: st.fault,
                    tbl_len: st.tbl_len,
                    ctl: st.ctl,
                };
                ctx.user_space().write_val(a1 as Vaddr, &out)?;
                Ok(SyscallReturn::Return(0))
            }
            SEG_OP_READ_SLOT => {
                let slot = a1 as usize;
                let Some(entry) = segment::read_slot(slot) else {
                    return_errno_with_message!(Errno::EINVAL, "invalid segment slot");
                };
                let out = UserSegEntry {
                    base: entry.base,
                    length: entry.length,
                    perm: entry.perm,
                    meta: entry.meta,
                };
                ctx.user_space().write_val(a2 as Vaddr, &out)?;
                Ok(SyscallReturn::Return(0))
            }
            SEG_OP_RESET_STATS => {
                segment::reset_stats();
                Ok(SyscallReturn::Return(0))
            }
            _ => return_errno_with_message!(Errno::EINVAL, "unknown seg_ctl op"),
        }
    }
}
