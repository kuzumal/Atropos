// SPDX-License-Identifier: MPL-2.0

use align_ext::AlignExt;

use super::SyscallReturn;
use crate::{prelude::*, vm::perms::VmPerms};

pub fn sys_mprotect(addr: Vaddr, len: usize, perms: u64, ctx: &Context) -> Result<SyscallReturn> {
    let vm_perms = VmPerms::from_bits_truncate(perms as u32);
    debug!(
        "addr = 0x{:x}, len = 0x{:x}, perms = {:?}",
        addr, len, vm_perms
    );
    let root_vmar = ctx.process.root_vmar();

    // According to linux behavior,
    // <https://elixir.bootlin.com/linux/v6.0.9/source/mm/mprotect.c#L681>,
    // the addr is checked even if len is 0.
    if addr % PAGE_SIZE != 0 {
        return_errno_with_message!(Errno::EINVAL, "the start address should be page aligned");
    }
    if len == 0 {
        return Ok(SyscallReturn::Return(0));
    }
    if len > isize::MAX as usize {
        return_errno_with_message!(Errno::ENOMEM, "len align overflow");
    }

    let len = len.align_up(PAGE_SIZE);
    let end = addr.checked_add(len).ok_or(Error::with_message(
        Errno::ENOMEM,
        "integer overflow when (addr + len)",
    ))?;
    let range = addr..end;

    // On x86, `PROT_WRITE` implies `PROT_READ`.
    // <https://man7.org/linux/man-pages/man2/mprotect.2.html>
    #[cfg(target_arch = "x86_64")]
    let vm_perms = if !vm_perms.contains(VmPerms::READ) && vm_perms.contains(VmPerms::WRITE) {
        vm_perms | VmPerms::READ
    } else {
        vm_perms
    };

    root_vmar.protect(vm_perms, range)?;
    Ok(SyscallReturn::Return(0))
}

/// Linux `pkey_mprotect(void *addr, size_t len, int prot, int pkey)` (RISC-V syscall 288).
pub fn sys_pkey_mprotect(
    addr: Vaddr,
    len: usize,
    perms: u64,
    pkey: i32,
    ctx: &Context,
) -> Result<SyscallReturn> {
    if pkey == -1 {
        return sys_mprotect(addr, len, perms, ctx);
    }
    if !(0..16).contains(&pkey) {
        return_errno_with_message!(Errno::EINVAL, "invalid pkey");
    }
    let root_vmar = ctx.process.root_vmar();
    let pkey_u8 = pkey as u8;
    if pkey_u8 != 0 && !root_vmar.pkey_is_allocated(pkey_u8) {
        return_errno_with_message!(Errno::EINVAL, "pkey is not allocated");
    }

    if addr % PAGE_SIZE != 0 {
        return_errno_with_message!(Errno::EINVAL, "the start address should be page aligned");
    }
    if len == 0 {
        return Ok(SyscallReturn::Return(0));
    }
    if len > isize::MAX as usize {
        return_errno_with_message!(Errno::ENOMEM, "len align overflow");
    }

    let vm_perms = VmPerms::from_bits_truncate(perms as u32);
    let len = len.align_up(PAGE_SIZE);
    let end = addr.checked_add(len).ok_or(Error::with_message(
        Errno::ENOMEM,
        "integer overflow when (addr + len)",
    ))?;
    let range = addr..end;

    #[cfg(target_arch = "riscv64")]
    if pkey_u8 != 0 {
        ostd::arch::mpk_mark_active();
    }

    root_vmar.protect_with_pkey(vm_perms, range, pkey_u8)?;
    Ok(SyscallReturn::Return(0))
}

/// Linux `pkey_alloc(unsigned int flags, unsigned int access_rights)` (RISC-V syscall 289).
pub fn sys_pkey_alloc(flags: u32, access_rights: u32, ctx: &Context) -> Result<SyscallReturn> {
    if flags != 0 {
        return_errno_with_message!(Errno::EINVAL, "pkey_alloc flags must be 0");
    }
    // Only PKEY_DISABLE_ACCESS (0x1) and PKEY_DISABLE_WRITE (0x2) are valid.
    if (access_rights & !0x3u32) != 0 {
        return_errno_with_message!(Errno::EINVAL, "invalid pkey_alloc access_rights");
    }

    let root_vmar = ctx.process.root_vmar();
    let pkey = root_vmar.pkey_alloc()?;

    #[cfg(target_arch = "riscv64")]
    {
        unsafe {
            core::arch::asm!("csrs scounteren, {}", in(reg) 0x7u64, options(nomem, nostack));
        }
        ostd::arch::mpk_mark_active();
        let shift = (pkey as u32) * 2;
        let cur = ostd::arch::mpk_read_pkru();
        let next = (cur & !(0x3u32 << shift)) | ((access_rights & 0x3u32) << shift);
        ostd::arch::mpk_write_pkru(next);
    }

    Ok(SyscallReturn::Return(pkey as isize))
}

/// Linux `pkey_free(int pkey)` (RISC-V syscall 290).
pub fn sys_pkey_free(pkey: i32, ctx: &Context) -> Result<SyscallReturn> {
    if !(1..16).contains(&pkey) {
        return_errno_with_message!(Errno::EINVAL, "invalid pkey");
    }
    let root_vmar = ctx.process.root_vmar();
    root_vmar.pkey_free(pkey as u8)?;
    Ok(SyscallReturn::Return(0))
}
