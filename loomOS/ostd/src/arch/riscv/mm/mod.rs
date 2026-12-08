// SPDX-License-Identifier: MPL-2.0

use alloc::fmt;
use core::{
    ops::Range,
    sync::atomic::{AtomicBool, Ordering},
};

pub(crate) use util::{__memcpy_fallible, __memset_fallible};

use crate::{
    mm::{
        page_prop::{CachePolicy, PageFlags, PageProperty, PrivilegedPageFlags as PrivFlags},
        page_table::PageTableEntryTrait,
        Paddr, PagingConstsTrait, PagingLevel, Vaddr, PAGE_SIZE,
    },
    Pod,
};
use spin::Once;

use crate::arch::boot::DEVICE_TREE;

mod util;

pub(crate) const NR_ENTRIES_PER_PAGE: usize = 512;

#[derive(Clone, Debug, Default)]
pub struct PagingConsts {}

impl PagingConstsTrait for PagingConsts {
    const BASE_PAGE_SIZE: usize = 4096;
    const NR_LEVELS: PagingLevel = 4;
    const ADDRESS_WIDTH: usize = 48;
    const HIGHEST_TRANSLATION_LEVEL: PagingLevel = 4;
    const PTE_SIZE: usize = core::mem::size_of::<PageTableEntry>();
}

bitflags::bitflags! {
    #[derive(Pod)]
    #[repr(C)]
    /// Possible flags for a page table entry.
    pub struct PageTableFlags: usize {
        /// Specifies whether the mapped frame or page table is valid.
        const VALID =           1 << 0;
        /// Controls whether reads to the mapped frames are allowed.
        const READABLE =        1 << 1;
        /// Controls whether writes to the mapped frames are allowed.
        const WRITABLE =        1 << 2;
        /// Controls whether execution code in the mapped frames are allowed.
        const EXECUTABLE =      1 << 3;
        /// Controls whether accesses from userspace (i.e. U-mode) are permitted.
        const USER =            1 << 4;
        /// Indicates that the mapping is present in all address spaces, so it isn't flushed from
        /// the TLB on an address space switch.
        const GLOBAL =          1 << 5;
        /// Whether the memory area represented by this entry is accessed.
        const ACCESSED =        1 << 6;
        /// Whether the memory area represented by this entry is modified.
        const DIRTY =           1 << 7;
        // PBMT: Non-cacheable, idempotent, weakly-ordered (RVWMO), main memory
        const PBMT_NC =         1 << 61;
        // PBMT: Non-cacheable, non-idempotent, strongly-ordered (I/O ordering), I/O
        const PBMT_IO =         1 << 62;
        /// Naturally aligned power-of-2
        const NAPOT =           1 << 63;
    }
}

pub(crate) fn tlb_flush_addr(vaddr: Vaddr) {
    unsafe {
        riscv::asm::sfence_vma(0, vaddr);
    }
}

pub(crate) fn tlb_flush_addr_range(range: &Range<Vaddr>) {
    for vaddr in range.clone().step_by(PAGE_SIZE) {
        tlb_flush_addr(vaddr);
    }
}

pub(crate) fn tlb_flush_all_excluding_global() {

    riscv::asm::sfence_vma_all()
}

pub(crate) fn tlb_flush_all_including_global() {
    riscv::asm::sfence_vma_all()
}

#[derive(Clone, Copy, Pod, Default)]
#[repr(C)]
pub struct PageTableEntry(usize);

/// Activate the given level 4 page table.
///
/// "satp" register doesn't have a field that encodes the cache policy,
/// so `_root_pt_cache` is ignored.
///
/// # Safety
///
/// Changing the level 4 page table is unsafe, because it's possible to violate memory safety by
/// changing the page mapping.
pub unsafe fn activate_page_table(root_paddr: Paddr, _root_pt_cache: CachePolicy) {
    assert!(root_paddr % PagingConsts::BASE_PAGE_SIZE == 0);
    let ppn = root_paddr >> 12;
    // let mode = detect_satp_mode();    // If we want to support Sv39, we need to detect the mode
    let mode = riscv::register::satp::Mode::Sv48;
    riscv::register::satp::set(mode, 0, ppn);
    // SFENCE.VMA after SATP write to ensure new table visible
    riscv::asm::sfence_vma_all();
    // crate::early_println!("[satp] satp set + sfence.vma_all done");
}

pub fn current_page_table_paddr() -> Paddr {
    riscv::register::satp::read().ppn() << 12
}

impl PageTableEntry {
    const PHYS_ADDR_MASK: usize = 0x003F_FFFF_FFFF_FC00;
    /// 4-bit Intel-style MPK protection key in Sv48/Sv39 leaf PTE bits [62:59].
    const PKEY_SHIFT: usize = 59;
    const PKEY_MASK: usize = 0xFusize << 59;

    fn new_paddr(paddr: Paddr) -> Self {
        let ppn = paddr >> 12;
        Self(ppn << 10)
    }
}

/// Tracks whether MPK syscalls have been used on this boot so non-MPK bitstreams
/// (AtroposV1/AtroposV2) never execute MPK CSR instructions.
static MPK_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Mark MPK as active in the kernel (called by `pkey_alloc` / `pkey_mprotect`).
pub fn mpk_mark_active() {
    MPK_ACTIVE.store(true, Ordering::Release);
}

/// Returns true if MPK has been activated.
#[inline]
pub fn mpk_is_active() -> bool {
    MPK_ACTIVE.load(Ordering::Acquire)
}

/// Read the 32-bit PKRU register via CSR 0x800 (`upkru`).
/// Caller must ensure hardware supports MPK (`mpk_is_active()`).
#[inline]
pub fn mpk_read_pkru() -> u32 {
    let val: usize;
    unsafe {
        core::arch::asm!("csrr {}, 0x800", out(reg) val, options(nomem, nostack));
    }
    val as u32
}

/// Write the 32-bit PKRU register via CSR 0x800 (`upkru`).
/// Caller must ensure hardware supports MPK (`mpk_is_active()`).
#[inline]
pub fn mpk_write_pkru(val: u32) {
    let v = val as usize;
    unsafe {
        core::arch::asm!("csrw 0x800, {}", in(reg) v, options(nomem, nostack));
    }
}

/// Check if an access to a mapped user page with `pkey` violates current PKRU.
/// Safe to call unconditionally: returns `false` with zero CSR reads when MPK is inactive.
#[inline]
pub fn mpk_is_fault(pkey: u8, is_write: bool) -> bool {
    if !mpk_is_active() {
        return false;
    }
    let pkru = mpk_read_pkru();
    let shift = ((pkey & 0xF) as u32) * 2;
    let ad = ((pkru >> shift) & 1) != 0;
    let wd = ((pkru >> (shift + 1)) & 1) != 0;
    ad || (is_write && wd)
}

/// Tracks whether AstroposMMP syscalls have been used on this boot so non-MMP bitstreams
/// (AtroposV2 / AtroposMPK) never execute MMP CSR context-switch instructions.
static MMP_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Mark MMP as active in the kernel (called by `SYS_MMP_CTL` when enabling MMP).
pub fn mmp_mark_active() {
    MMP_ACTIVE.store(true, Ordering::Release);
}

/// Returns true if MMP has been activated.
#[inline]
pub fn mmp_is_active() -> bool {
    MMP_ACTIVE.load(Ordering::Acquire)
}

/// Read current hardware MMP control, PDID, and PMTB CSRs (`0x5C0`, `0x5C1`, `0x5C2`).
#[inline]
pub fn mmp_read_state() -> (u64, u64, u64) {
    let (ctl, pdid, pmtb): (u64, u64, u64);
    unsafe {
        core::arch::asm!("csrr {}, 0x5C0", out(reg) ctl, options(nomem, nostack));
        core::arch::asm!("csrr {}, 0x5C1", out(reg) pdid, options(nomem, nostack));
        core::arch::asm!("csrr {}, 0x5C2", out(reg) pmtb, options(nomem, nostack));
    }
    (ctl, pdid, pmtb)
}

/// Atomically swap hardware MMP `(pmtb, pdid, ctl)` on thread context switch.
#[inline]
pub fn mmp_write_state(ctl: u64, pdid: u64, pmtb: u64) {
    unsafe {
        core::arch::asm!("csrw 0x5C0, {}", in(reg) 0u64, options(nomem, nostack));
        core::arch::asm!("csrw 0x5C2, {}", in(reg) pmtb, options(nomem, nostack));
        core::arch::asm!("csrw 0x5C1, {}", in(reg) pdid, options(nomem, nostack));
        core::arch::asm!("csrw 0x5C0, {}", in(reg) ctl, options(nomem, nostack));
    }
}

/// Parse a bit-flag bits `val` in the representation of `from` to `to` in bits.
macro_rules! parse_flags {
    ($val:expr, $from:expr, $to:expr) => {
        ($val as usize & $from.bits() as usize) >> $from.bits().ilog2() << $to.bits().ilog2()
    };
}

impl PageTableEntryTrait for PageTableEntry {
    fn is_present(&self) -> bool {
        self.0 & PageTableFlags::VALID.bits() != 0
    }

    fn new_page(paddr: Paddr, _level: PagingLevel, prop: PageProperty) -> Self {
        let mut pte = Self::new_paddr(paddr);
        pte.set_prop(prop);
        pte
    }

    fn new_pt(paddr: Paddr) -> Self {
        // In RISC-V, non-leaf PTE should have RWX = 000,
        // and D, A, and U are reserved for future standard use.
        let pte = Self::new_paddr(paddr);
        PageTableEntry(pte.0 | PageTableFlags::VALID.bits())
    }

    fn paddr(&self) -> Paddr {
        let ppn = (self.0 & Self::PHYS_ADDR_MASK) >> 10;
        ppn << 12
    }

    fn prop(&self) -> PageProperty {
        let flags = parse_flags!(self.0, PageTableFlags::READABLE, PageFlags::R)
            | parse_flags!(self.0, PageTableFlags::WRITABLE, PageFlags::W)
            | parse_flags!(self.0, PageTableFlags::EXECUTABLE, PageFlags::X)
            | parse_flags!(self.0, PageTableFlags::ACCESSED, PageFlags::ACCESSED)
            | parse_flags!(self.0, PageTableFlags::DIRTY, PageFlags::DIRTY);
        let pkey_bits = ((self.0 & Self::PKEY_MASK) >> Self::PKEY_SHIFT) << 2;
        let priv_flags = parse_flags!(self.0, PageTableFlags::USER, PrivFlags::USER)
            | parse_flags!(self.0, PageTableFlags::GLOBAL, PrivFlags::GLOBAL)
            | pkey_bits;

        let cache = if !mpk_is_active() && (self.0 & PageTableFlags::PBMT_IO.bits() != 0) {
            CachePolicy::Uncacheable
        } else {
            CachePolicy::Writeback
        };

        PageProperty {
            flags: PageFlags::from_bits(flags as u8).unwrap(),
            cache,
            priv_flags: PrivFlags::from_bits(priv_flags as u8).unwrap(),
        }
    }

    fn set_prop(&mut self, prop: PageProperty) {
        let mut flags = PageTableFlags::VALID.bits()
            | parse_flags!(prop.flags.bits(), PageFlags::R, PageTableFlags::READABLE)
            | parse_flags!(prop.flags.bits(), PageFlags::W, PageTableFlags::WRITABLE)
            | parse_flags!(prop.flags.bits(), PageFlags::X, PageTableFlags::EXECUTABLE)
            // Rocket does not set A/D in hardware; pre-set to avoid faults on first access
            | parse_flags!(prop.flags.bits(), PageFlags::ACCESSED, PageTableFlags::ACCESSED)
            | parse_flags!(prop.flags.bits(), PageFlags::DIRTY, PageTableFlags::DIRTY)
            | parse_flags!(
                prop.priv_flags.bits(),
                PrivFlags::USER,
                PageTableFlags::USER
            )
            | parse_flags!(
                prop.priv_flags.bits(),
                PrivFlags::GLOBAL,
                PageTableFlags::GLOBAL
            );

        match prop.cache {
            CachePolicy::Writeback => (),
            CachePolicy::Uncacheable => {
                // Do not set PBMT bits in PTE. Rocket‑Chip may not implement Svpbmt,
                // and QEMU also models I/O ordering via PMA. Rely on PMA/device type
                // for I/O semantics; keep PTE PBMT=0 to remain compatible.
            }
            _ => panic!("unsupported cache policy"),
        }

        let pkey_bits = ((prop.pkey() as usize) & 0xF) << Self::PKEY_SHIFT;
        self.0 = (self.0 & Self::PHYS_ADDR_MASK) | flags | pkey_bits;
    }

    fn is_last(&self, level: PagingLevel) -> bool {
        let rwx = PageTableFlags::READABLE | PageTableFlags::WRITABLE | PageTableFlags::EXECUTABLE;
        level == 1 || (self.0 & rwx.bits()) != 0
    }
}

impl fmt::Debug for PageTableEntry {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let mut f = f.debug_struct("PageTableEntry");
        f.field("raw", &format_args!("{:#x}", self.0))
            .field("paddr", &format_args!("{:#x}", self.paddr()))
            .field("present", &self.is_present())
            .field(
                "flags",
                &PageTableFlags::from_bits_truncate(self.0 & !Self::PHYS_ADDR_MASK),
            )
            .field("prop", &self.prop())
            .finish()
    }
}

// Choose satp mode dynamically from FDT's CPU mmu-type. Default to Sv39 for
// Rocket compatibility when information is missing.
static SATP_MODE: Once<riscv::register::satp::Mode> = Once::new();

fn detect_satp_mode() -> riscv::register::satp::Mode {
    *SATP_MODE.call_once(|| {
        // Best-effort: if FDT not ready (extremely early), fall back to Sv39.
        let fdt = match DEVICE_TREE.get() { Some(f) => f, None => return riscv::register::satp::Mode::Sv39 };
        // Probe the first CPU node's mmu-type. Common values: "riscv,sv39", "riscv,sv48".
        let mut mode = riscv::register::satp::Mode::Sv39;
        if let Some(cpu0) = fdt.cpus().next() {
            // Some FDT crates may not expose a typed mmu_type() accessor.
            // Read the raw property instead.
            if let Some(prop) = cpu0.property("mmu-type") {
                if let Some(mmu) = prop.as_str() {
                    if mmu == "riscv,sv48" {
                        mode = riscv::register::satp::Mode::Sv48;
                    } else if mmu == "riscv,sv39" {
                        mode = riscv::register::satp::Mode::Sv39;
                    }
                }
            }
        }
        mode
    })
}
