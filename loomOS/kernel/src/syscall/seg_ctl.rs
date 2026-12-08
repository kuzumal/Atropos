// SPDX-License-Identifier: MPL-2.0
//! Syscall `SYS_SEG_CTL (460)` for configuring fine-grained sub-page hardware
//! segment isolation (8 hardware segment registers + protected memory segment
//! table spill), plus per-thread hardware segment domain context switching.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use super::SyscallReturn;
use crate::{prelude::*, process::posix_thread::PosixThread};

const SEG_OP_SET_SLOT: u64 = 0;
const SEG_OP_INSERT: u64 = 1;
const SEG_OP_CLEAR_ALL: u64 = 2;
const SEG_OP_SET_ENABLE: u64 = 3;
const SEG_OP_GET_STATS: u64 = 4;
const SEG_OP_READ_SLOT: u64 = 5;
const SEG_OP_RESET_STATS: u64 = 6;
const SEG_OP_GET_CTX_SWITCHES: u64 = 7;

#[derive(Debug, Default, Clone, Copy)]
pub struct ThreadSegDomain {
    pub ctl: u64,
    pub slots: [(u64, u64, u64); 8], // (base, length, perm)
}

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

const MAX_SEG_CPUS: usize = 16;
static SEG_IS_ACTIVE: AtomicBool = AtomicBool::new(false);
static ACTIVE_SEG_TID: [AtomicU32; MAX_SEG_CPUS] = [const { AtomicU32::new(0) }; MAX_SEG_CPUS];
static SEG_CTX_SWITCHES: AtomicU64 = AtomicU64::new(0);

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

    #[inline]
    pub fn cur_cpu_idx() -> usize {
        use ostd::cpu::PinCurrentCpu;
        let guard = ostd::trap::disable_local();
        let cpu = guard.current_cpu().as_usize();
        if cpu < super::MAX_SEG_CPUS {
            cpu
        } else {
            0
        }
    }
}

/// Synchronize the hardware SegmentUnit CSRs with `posix_thread`'s saved
/// segment domain right before returning to U-mode.
/// Fast path when resuming the same thread on the same CPU: 1 atomic load, 0 CSR writes.
#[cfg(target_arch = "riscv64")]
#[inline]
pub fn sync_thread_segment_context(posix_thread: &PosixThread) {
    use ostd::arch::riscv::segment;

    if !SEG_IS_ACTIVE.load(Ordering::Acquire) {
        return;
    }

    let cpu = hw::cur_cpu_idx();
    let tid = posix_thread.tid();
    if ACTIVE_SEG_TID[cpu].load(Ordering::Relaxed) == tid {
        return;
    }

    if posix_thread.has_seg_domain() {
        let dom = *posix_thread.seg_domain().lock();
        // Disable enforcement while swapping slots, then load all 8 hardware slots
        // and atomically re-enable the thread's segment control register.
        segment::write_ctl(0);
        for (i, &(base, length, perm)) in dom.slots.iter().enumerate() {
            segment::set_slot(i, base, length, perm);
        }
        segment::write_ctl(dom.ctl);
        SEG_CTX_SWITCHES.fetch_add(1, Ordering::Relaxed);
    } else {
        // Switching to a thread without segment isolation (e.g., Master, shell, seg_stat):
        // clear SEG_CTL_EN so stale worker segment bounds never block it.
        if (segment::read_ctl() & segment::SEG_CTL_EN) != 0 {
            segment::write_ctl(0);
        }
    }

    ACTIVE_SEG_TID[cpu].store(tid, Ordering::Relaxed);
}

/// Disable a thread's saved segment enforcement flag after a hardware segment
/// access fault so signal delivery / termination does not immediately re-fault.
#[cfg(target_arch = "riscv64")]
pub fn disable_thread_segment_on_fault(posix_thread: &PosixThread) {
    use ostd::arch::riscv::segment;
    if posix_thread.has_seg_domain() {
        let mut dom = posix_thread.seg_domain().lock();
        dom.ctl &= !segment::SEG_CTL_EN;
        posix_thread.set_has_seg_domain(false);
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

        SEG_IS_ACTIVE.store(true, Ordering::Release);
        hw::ensure_spill_table();

        match op {
            SEG_OP_SET_SLOT => {
                let slot = a1 as usize;
                if slot >= segment::NUM_HW_SEGMENTS {
                    return_errno_with_message!(Errno::EINVAL, "invalid segment slot");
                }
                let perm = a4 & 0x1F;
                segment::set_slot(slot, a2, a3, perm);
                {
                    let mut dom = ctx.posix_thread.seg_domain().lock();
                    dom.slots[slot] = (a2, a3, perm);
                }
                ACTIVE_SEG_TID[hw::cur_cpu_idx()].store(ctx.posix_thread.tid(), Ordering::Relaxed);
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
                {
                    let mut dom = ctx.posix_thread.seg_domain().lock();
                    dom.slots = [(0, 0, 0); 8];
                }
                ACTIVE_SEG_TID[hw::cur_cpu_idx()].store(ctx.posix_thread.tid(), Ordering::Relaxed);
                Ok(SyscallReturn::Return(0))
            }
            SEG_OP_SET_ENABLE => {
                // Allow U-mode rdcycle/rdtime/rdinstret for low-overhead worker spawn / eval timing.
                unsafe {
                    core::arch::asm!("csrs scounteren, {}", in(reg) 0x7u64, options(nomem, nostack));
                }
                // Allow user to toggle EN, TBL_EN, and optionally USER_CFG / STRICT_LOCK;
                // never allow user syscall to enable SUP_EN.
                let allowed_mask = segment::SEG_CTL_EN
                    | segment::SEG_CTL_TBL_EN
                    | segment::SEG_CTL_USER_CFG
                    | segment::SEG_CTL_STRICT_LOCK;
                let cur = segment::read_ctl() & !allowed_mask;
                let new_ctl = cur | (a1 & allowed_mask);
                {
                    let mut dom = ctx.posix_thread.seg_domain().lock();
                    dom.ctl = new_ctl;
                }
                ctx.posix_thread
                    .set_has_seg_domain((new_ctl & segment::SEG_CTL_EN) != 0);
                segment::write_ctl(new_ctl);
                ACTIVE_SEG_TID[hw::cur_cpu_idx()].store(ctx.posix_thread.tid(), Ordering::Relaxed);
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
                unsafe {
                    core::arch::asm!("csrs scounteren, {}", in(reg) 0x7u64, options(nomem, nostack));
                }
                segment::reset_stats();
                SEG_CTX_SWITCHES.store(0, Ordering::Relaxed);
                Ok(SyscallReturn::Return(0))
            }
            SEG_OP_GET_CTX_SWITCHES => {
                Ok(SyscallReturn::Return(
                    SEG_CTX_SWITCHES.load(Ordering::Relaxed) as isize,
                ))
            }
            _ => return_errno_with_message!(Errno::EINVAL, "unknown seg_ctl op"),
        }
    }
}
