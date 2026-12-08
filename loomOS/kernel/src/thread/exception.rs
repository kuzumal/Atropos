// SPDX-License-Identifier: MPL-2.0

#![allow(unused_variables)]

use aster_rights::Full;
use ostd::{cpu::*, mm::VmSpace, user::UserContextApi};

use crate::{
    prelude::*,
    process::signal::signals::fault::FaultSignal,
    vm::{page_fault_handler::PageFaultHandler, perms::VmPerms, vmar::Vmar},
};

/// Page fault information converted from [`CpuExceptionInfo`].
///
/// `From<CpuExceptionInfo>` should be implemented for this struct.
/// If `CpuExceptionInfo` is a page fault, `try_from` should return `Ok(PageFaultInfo)`,
/// or `Err(())` (no error information) otherwise.
pub struct PageFaultInfo {
    /// The virtual address where a page fault occurred.
    pub address: Vaddr,

    /// The [`VmPerms`] required by the memory operation that causes page fault.
    /// For example, a "store" operation may require `VmPerms::WRITE`.
    pub required_perms: VmPerms,
}

/// We can't handle most exceptions, just send self a fault signal before return to user space.
pub fn handle_exception(ctx: &Context, context: &UserContext) {
    let trap_info = context.trap_information();
    log_trap_info(trap_info);

    if let Ok(page_fault_info) = PageFaultInfo::try_from(trap_info) {
        // ostd::early_println!(
        //     "[pf] addr=0x{:x} perms={:?}",
        //     page_fault_info.address,
        //     page_fault_info.required_perms
        // );
        if handle_page_fault_from_vmar(ctx.process.root_vmar(), &page_fault_info).is_ok() {
            // ostd::early_println!("[pf] handled OK");
            return;
        } else {
            let regs = context.general_regs();
            ostd::early_println!(
                "[pf] handler FAILED pid={} exc={:?} addr=0x{:x} sepc=0x{:x} ra=0x{:x} sp=0x{:x} a0=0x{:x} a1=0x{:x} a2=0x{:x}",
                ctx.process.pid(),
                trap_info.code,
                page_fault_info.address,
                context.instruction_pointer(),
                regs.ra,
                context.stack_pointer(),
                regs.a0,
                regs.a1,
                regs.a2,
            );
        }
    }

    #[cfg(target_arch = "riscv64")]
    {
        use riscv::register::scause::Exception;
        if matches!(
            trap_info.code,
            Exception::InstructionFault | Exception::LoadFault | Exception::StoreFault
        ) && !ostd::arch::mpk_is_active()
        {
            let ctl = ostd::arch::riscv::segment::read_ctl();
            if (ctl & ostd::arch::riscv::segment::SEG_CTL_EN) != 0 {
                ostd::arch::riscv::segment::write_ctl(
                    ctl & !ostd::arch::riscv::segment::SEG_CTL_EN,
                );
                crate::syscall::seg_ctl::disable_thread_segment_on_fault(ctx.posix_thread);
                ostd::early_println!(
                    "[seg-fault] pid={} tid={} exc={:?} addr=0x{:x} sepc=0x{:x} fcode={}",
                    ctx.process.pid(),
                    ctx.posix_thread.tid(),
                    trap_info.code,
                    trap_info.page_fault_addr,
                    context.instruction_pointer(),
                    (ctl >> 16) & 0xff,
                );
            }
        } else if matches!(trap_info.code, Exception::Breakpoint) {
            let st = ostd::arch::riscv::sec_sched::read_status();
            if (st & ostd::arch::riscv::sec_sched::SEC_ST_NONRET_EXPIRED) != 0 {
                let ctl = ostd::arch::riscv::segment::read_ctl();
                if (ctl & ostd::arch::riscv::segment::SEG_CTL_EN) != 0 {
                    ostd::arch::riscv::segment::write_ctl(
                        ctl & !ostd::arch::riscv::segment::SEG_CTL_EN,
                    );
                }
                let stats = ostd::arch::riscv::sec_sched::read_stats();
                let _ = ostd::arch::riscv::sec_sched::exec_cmd(
                    ostd::arch::riscv::sec_sched::SEC_CMD_CLEAR_STATUS,
                    0,
                    0,
                    0,
                );
                ostd::early_println!(
                    "[sec-preempt] pid={} sepc=0x{:x} nonret_preempts={}",
                    ctx.process.pid(),
                    context.instruction_pointer(),
                    stats.nonret_preempt,
                );
            }
        }
    }

    generate_fault_signal(trap_info, ctx);
}

/// Handles the page fault occurs in the input `VmSpace`.
pub(crate) fn handle_page_fault_from_vm_space(
    vm_space: &VmSpace,
    page_fault_info: &PageFaultInfo,
) -> core::result::Result<(), ()> {
    let current = current!();
    let root_vmar = current.root_vmar();

    // If page is not present or due to write access, we should ask the vmar try to commit this page
    debug_assert_eq!(
        Arc::as_ptr(root_vmar.vm_space()),
        vm_space as *const VmSpace
    );

    handle_page_fault_from_vmar(root_vmar, page_fault_info)
}

/// Handles the page fault occurs in the input `Vmar`.
pub(crate) fn handle_page_fault_from_vmar(
    root_vmar: &Vmar<Full>,
    page_fault_info: &PageFaultInfo,
) -> core::result::Result<(), ()> {
    if let Err(e) = root_vmar.handle_page_fault(page_fault_info) {
        warn!(
            "page fault handler failed: addr: 0x{:x}, err: {:?}",
            page_fault_info.address, e
        );
        return Err(());
    }
    Ok(())
}

/// generate a fault signal for current process.
fn generate_fault_signal(trap_info: &CpuExceptionInfo, ctx: &Context) {
    let signal = FaultSignal::from(trap_info);
    ctx.posix_thread.enqueue_signal(Box::new(signal));
}

fn log_trap_info(trap_info: &CpuExceptionInfo) {
    if let Ok(page_fault_info) = PageFaultInfo::try_from(trap_info) {
        trace!(
            "[Trap][PAGE_FAULT][page fault addr = 0x{:x}, err = {}]",
            trap_info.page_fault_addr,
            trap_info.error_code
        );
    } else {
        let exception = trap_info.cpu_exception();
        trace!("[Trap][{exception:?}][err = {}]", trap_info.error_code)
    }
}
