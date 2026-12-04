// SPDX-License-Identifier: MPL-2.0
//! Syscall `SYS_SEC_SCHED (461)` for AtroposV2 temporal security scheduling:
//! Move Semantic (LLC Move Table + MoveCache), Reentry Control, Domain Batching,
//! and S-mode-protected Cross-Boundary Preemption Watchdog.

use super::SyscallReturn;
use crate::prelude::*;

const SEC_OP_SET_CTL: u64           = 0;
const SEC_OP_EXEC: u64              = 1;
const SEC_OP_SET_DOMAIN: u64        = 2;
const SEC_OP_SET_COOLDOWN: u64      = 3;
const SEC_OP_SET_BATCH_LIMIT: u64   = 4;
const SEC_OP_GET_STATS: u64         = 5;
const SEC_OP_RESET_STATS: u64       = 6;
const SEC_OP_XCALL_ARM: u64         = 7;
const SEC_OP_XCALL_DISARM: u64      = 8;

#[derive(Debug, Default, Clone, Copy, Pod)]
#[repr(C)]
struct UserSecSchedStats {
    move_ok: u64,
    move_conflict: u64,
    reentry_ok: u64,
    reentry_block: u64,
    btb_flush: u64,
    nonret_preempt: u64,
    cache_hit: u64,
    cache_refill: u64,
    status: u64,
    ctl: u64,
    budget: u64,
    cur_domain: u64,
}

#[cfg(target_arch = "riscv64")]
mod hw {
    use ostd::arch::riscv::sec_sched;
    use ostd::mm::{Frame, FrameAllocOptions};
    use spin::Once;

    // Protected unmapped physical frame backing the LLC-coherent Move & Reentry tables.
    static SEC_TABLE_FRAME: Once<Frame<()>> = Once::new();

    pub fn ensure_sec_table() {
        let frame = SEC_TABLE_FRAME.call_once(|| {
            let f = FrameAllocOptions::new()
                .zeroed(true)
                .alloc_frame()
                .expect("failed to allocate AtroposV2 sec_sched LLC table frame");
            sec_sched::write_tbl_base(f.start_paddr());
            f
        });
        if sec_sched::read_tbl_base() == 0 {
            sec_sched::write_tbl_base(frame.start_paddr());
        }
    }
}

pub fn sys_sec_sched(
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
        return_errno_with_message!(Errno::ENOSYS, "sec_sched is RISC-V only");
    }

    #[cfg(target_arch = "riscv64")]
    {
        use ostd::arch::riscv::sec_sched;

        hw::ensure_sec_table();

        match op {
            SEC_OP_SET_CTL => {
                // Allow MOVE_EN, REENTRY_EN, BATCH_EN, NONRET_EN, NONRET_TM, TBL_EN, USER_CFG.
                // Never allow user syscall to enable NONRET_SUP_EN.
                let allowed = sec_sched::SEC_CTL_MOVE_EN
                    | sec_sched::SEC_CTL_REENTRY_EN
                    | sec_sched::SEC_CTL_BATCH_EN
                    | sec_sched::SEC_CTL_NONRET_EN
                    | sec_sched::SEC_CTL_NONRET_TM
                    | sec_sched::SEC_CTL_TBL_EN
                    | sec_sched::SEC_CTL_USER_CFG;
                sec_sched::write_ctl(a1 & allowed);
                Ok(SyscallReturn::Return(0))
            }
            SEC_OP_EXEC => {
                let st = sec_sched::exec_cmd(a1, a2, a3, a4);
                Ok(SyscallReturn::Return(st as isize))
            }
            SEC_OP_SET_DOMAIN => {
                sec_sched::write_domain(a1 & 0xFFFF);
                Ok(SyscallReturn::Return(0))
            }
            SEC_OP_SET_COOLDOWN => {
                sec_sched::write_cooldown(a1);
                Ok(SyscallReturn::Return(0))
            }
            SEC_OP_SET_BATCH_LIMIT => {
                sec_sched::write_batch_limit(a1 & 0xFFFF);
                Ok(SyscallReturn::Return(0))
            }
            SEC_OP_GET_STATS => {
                let st = sec_sched::read_stats();
                let out = UserSecSchedStats {
                    move_ok: st.move_ok,
                    move_conflict: st.move_conflict,
                    reentry_ok: st.reentry_ok,
                    reentry_block: st.reentry_block,
                    btb_flush: st.btb_flush,
                    nonret_preempt: st.nonret_preempt,
                    cache_hit: st.cache_hit,
                    cache_refill: st.cache_refill,
                    status: st.status,
                    ctl: st.ctl,
                    budget: st.budget,
                    cur_domain: st.cur_domain,
                };
                ctx.user_space().write_val(a1 as Vaddr, &out)?;
                Ok(SyscallReturn::Return(0))
            }
            SEC_OP_RESET_STATS => {
                sec_sched::reset_stats();
                Ok(SyscallReturn::Return(0))
            }
            SEC_OP_XCALL_ARM => {
                // Fast S-mode gate: optionally register Move (if a2!=0) + Reentry (if a3!=0) + arm watchdog (a1=budget)
                if a2 != 0 {
                    let _ = sec_sched::exec_cmd(sec_sched::SEC_CMD_MOVE_REGISTER, a2, a3, a4);
                }
                let st = sec_sched::exec_cmd(sec_sched::SEC_CMD_XCALL_ENTER, a1, 0, 0);
                Ok(SyscallReturn::Return(st as isize))
            }
            SEC_OP_XCALL_DISARM => {
                // Fast S-mode exit: disarm watchdog + optionally release Move (if a1!=0)
                let st = sec_sched::exec_cmd(sec_sched::SEC_CMD_XCALL_EXIT, 0, 0, 0);
                if a1 != 0 {
                    let _ = sec_sched::exec_cmd(sec_sched::SEC_CMD_MOVE_RELEASE, a1, a2, 0);
                }
                Ok(SyscallReturn::Return(st as isize))
            }
            _ => return_errno_with_message!(Errno::EINVAL, "unknown sec_sched op"),
        }
    }
}
