// SPDX-License-Identifier: MPL-2.0
//! Syscall `SYS_MMP_CTL (462)` for Mondrian Memory Protection (MMP) baseline.
//!
//! Minimal-intrusion kernel helper so userspace benchmarks can run MMP without
//! modifying LoomOS's VMAR, scheduler, or page-table subsystem:
//!   - `MMP_OP_ALLOC_POOL (0)`: allocate a physically contiguous VMO pool, map it
//!     shared RW into the calling process's address space, and return `{va, pa, size}`
//!     so userspace can build/update compressed Permissions Tables directly.
//!   - `MMP_OP_SET_CTL (1)`: configure `smmp_ctl` (EN, EXEC_EN, USER_CFG; never SUP_EN).
//!   - `MMP_OP_RESET_STATS (2)`: reset hardware MMP performance counters (`0x5E0..0x5E5`).
//!   - `MMP_OP_GET_STATS (3)`: read hardware MMP counters & control/PDID/PMTB state.

use align_ext::AlignExt;
use aster_rights::Rights;

use super::SyscallReturn;
use crate::{
    prelude::*,
    vm::{
        perms::VmPerms,
        vmo::{VmoFlags, VmoOptions},
    },
};

const MMP_OP_ALLOC_POOL: u64 = 0;
const MMP_OP_SET_CTL: u64 = 1;
const MMP_OP_RESET_STATS: u64 = 2;
const MMP_OP_GET_STATS: u64 = 3;

const MMP_CTL_EN: u64 = 1 << 0;
const MMP_CTL_EXEC_EN: u64 = 1 << 2;
const MMP_CTL_USER_CFG: u64 = 1 << 3;

#[derive(Debug, Default, Clone, Copy, Pod)]
#[repr(C)]
struct UserMmpPoolInfo {
    user_va: u64,
    phys_pa: u64,
    size: u64,
}

#[derive(Debug, Default, Clone, Copy, Pod)]
#[repr(C)]
struct UserMmpStats {
    hit: u64,
    miss: u64,
    walk_loads: u64,
    dom_switch: u64,
    plb_flush: u64,
    fault: u64,
    ctl: u64,
    pdid: u64,
    pmtb: u64,
}

#[cfg(target_arch = "riscv64")]
mod hw {
    use core::arch::asm;

    #[inline]
    pub fn read_ctl() -> u64 {
        let v: u64;
        unsafe { asm!("csrr {}, 0x5C0", out(reg) v, options(nomem, nostack)) };
        v
    }
    #[inline]
    pub fn write_ctl(v: u64) {
        unsafe { asm!("csrw 0x5C0, {}", in(reg) v, options(nomem, nostack)) };
    }
    #[inline]
    pub fn read_pdid() -> u64 {
        let v: u64;
        unsafe { asm!("csrr {}, 0x5C1", out(reg) v, options(nomem, nostack)) };
        v
    }
    #[inline]
    pub fn read_pmtb() -> u64 {
        let v: u64;
        unsafe { asm!("csrr {}, 0x5C2", out(reg) v, options(nomem, nostack)) };
        v
    }
    #[inline]
    pub fn reset_stats() {
        let z: u64 = 0;
        unsafe {
            asm!(
                "csrw 0x5E0, {0}",
                "csrw 0x5E1, {0}",
                "csrw 0x5E2, {0}",
                "csrw 0x5E3, {0}",
                "csrw 0x5E4, {0}",
                "csrw 0x5E5, {0}",
                in(reg) z,
                options(nomem, nostack)
            );
        }
    }
    #[inline]
    pub fn read_stats() -> (u64, u64, u64, u64, u64, u64) {
        let (hit, miss, walk_loads, dom_switch, plb_flush, fault): (u64, u64, u64, u64, u64, u64);
        unsafe {
            asm!("csrr {}, 0x5E0", out(reg) hit, options(nomem, nostack));
            asm!("csrr {}, 0x5E1", out(reg) miss, options(nomem, nostack));
            asm!("csrr {}, 0x5E2", out(reg) walk_loads, options(nomem, nostack));
            asm!("csrr {}, 0x5E3", out(reg) dom_switch, options(nomem, nostack));
            asm!("csrr {}, 0x5E4", out(reg) plb_flush, options(nomem, nostack));
            asm!("csrr {}, 0x5E5", out(reg) fault, options(nomem, nostack));
        }
        (hit, miss, walk_loads, dom_switch, plb_flush, fault)
    }
}

pub fn sys_mmp_ctl(
    op: u64,
    a1: u64,
    a2: u64,
    _a3: u64,
    _a4: u64,
    ctx: &Context,
) -> Result<SyscallReturn> {
    #[cfg(not(target_arch = "riscv64"))]
    {
        let _ = (op, a1, a2, ctx);
        return_errno_with_message!(Errno::ENOSYS, "MMP is RISC-V only");
    }

    #[cfg(target_arch = "riscv64")]
    match op {
        MMP_OP_ALLOC_POOL => {
            let req_size = (a1 as usize).max(PAGE_SIZE).align_up(PAGE_SIZE);
            // Cap pool at 4 MiB (1024 contiguous 4KiB pages)
            if req_size > 1024 * PAGE_SIZE {
                return_errno_with_message!(Errno::EINVAL, "MMP pool size too large");
            }
            let vmo = VmoOptions::<Rights>::new(req_size)
                .flags(VmoFlags::CONTIGUOUS)
                .alloc()?;
            let first_frame = vmo.commit_page(0)?;
            let phys_pa = first_frame.start_paddr() as u64;

            let root_vmar = ctx.process.root_vmar();
            let user_va = root_vmar
                .new_map(req_size, VmPerms::READ | VmPerms::WRITE)?
                .is_shared(true)
                .vmo(vmo)
                .build()? as u64;

            let info = UserMmpPoolInfo {
                user_va,
                phys_pa,
                size: req_size as u64,
            };
            ctx.user_space().write_val(a2 as Vaddr, &info)?;
            Ok(SyscallReturn::Return(0))
        }
        MMP_OP_SET_CTL => {
            // Allow U-mode rdcycle/rdtime/rdinstret for low-overhead MMP microbenchmarking.
            unsafe { core::arch::asm!("csrs scounteren, {}", in(reg) 0x7u64, options(nomem, nostack)) };
            let allowed = MMP_CTL_EN | MMP_CTL_EXEC_EN | MMP_CTL_USER_CFG;
            if (a1 & MMP_CTL_EN) != 0 {
                ostd::arch::mmp_mark_active();
            }
            let cur = hw::read_ctl() & !allowed;
            hw::write_ctl(cur | (a1 & allowed));
            Ok(SyscallReturn::Return(0))
        }
        MMP_OP_RESET_STATS => {
            hw::reset_stats();
            Ok(SyscallReturn::Return(0))
        }
        MMP_OP_GET_STATS => {
            let (hit, miss, walk_loads, dom_switch, plb_flush, fault) = hw::read_stats();
            let out = UserMmpStats {
                hit,
                miss,
                walk_loads,
                dom_switch,
                plb_flush,
                fault,
                ctl: hw::read_ctl(),
                pdid: hw::read_pdid(),
                pmtb: hw::read_pmtb(),
            };
            ctx.user_space().write_val(a1 as Vaddr, &out)?;
            Ok(SyscallReturn::Return(0))
        }
        _ => return_errno_with_message!(Errno::EINVAL, "unknown mmp_ctl op"),
    }
}
