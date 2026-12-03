// SPDX-License-Identifier: MPL-2.0

use ostd::cpu::{CpuExceptionInfo, UserContext};
use riscv::register::scause::Exception;

use crate::process::signal::{
    constants::*, sig_num::SigNum, signals::fault::FaultSignal, SignalContext,
};

impl SignalContext for UserContext {
    fn set_arguments(&mut self, sig_num: SigNum, siginfo_addr: usize, ucontext_addr: usize) {
        self.set_a0(sig_num.as_u8() as usize);
        self.set_a1(siginfo_addr);
        self.set_a2(ucontext_addr);
    }
}

impl From<&CpuExceptionInfo> for FaultSignal {
    fn from(trap_info: &CpuExceptionInfo) -> Self {
        let (num, code, addr) = match trap_info.code {
            Exception::InstructionPageFault
            | Exception::LoadPageFault
            | Exception::StorePageFault => {
                (SIGSEGV, SEGV_MAPERR, Some(trap_info.page_fault_addr as u64))
            }
            Exception::IllegalInstruction => (SIGILL, ILL_ILLOPC, None),
            Exception::InstructionMisaligned
            | Exception::LoadMisaligned
            | Exception::StoreMisaligned => {
                (SIGBUS, BUS_ADRALN, Some(trap_info.page_fault_addr as u64))
            }
            Exception::InstructionFault | Exception::LoadFault | Exception::StoreFault => {
                (SIGBUS, BUS_ADRERR, Some(trap_info.page_fault_addr as u64))
            }
            Exception::Breakpoint => (SIGTRAP, 0, None),
            _ => (SIGSEGV, SEGV_MAPERR, Some(trap_info.page_fault_addr as u64)),
        };
        FaultSignal::new(num, code, addr)
    }
}
