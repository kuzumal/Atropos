/*
 * AtroposMPK — Intel-style Memory Protection Keys (MPK) Userspace Interface for Rocket-Chip
 *
 * Hardware specification (enabled exclusively in AtroposMPK / FireSimAtroposMPKConfig):
 *   - 16 protection keys (PKEY 0..15) encoded in Sv48/Sv39 leaf PTE bits [62:59].
 *   - 32-bit PKRU register:
 *       bit 2*k     (AD): Access Disable — blocks data reads and writes to U=1 pages with pkey=k.
 *       bit 2*k + 1 (WD): Write Disable  — blocks data writes to U=1 pages with pkey=k.
 *     Instruction fetches (ITLB) and supervisor pages (U=0) are unaffected.
 *     Violations raise LoadPageFault (13) / StorePageFault (15) -> SIGSEGV in LoomOS.
 *
 * Userspace instructions & CSRs:
 *   - wrpkru rs1 : custom-0 (0x0b), funct7=0x1b, funct3=0, rs2=0, rd=0 (serializing flush)
 *   - rdpkru rd  : custom-0 (0x0b), funct7=0x1c, funct3=0, rs2=0, rs1=0
 *   - CSR 0x800 (upkru)     : U/S/M R/W alias for 32-bit PKRU
 *   - CSR 0xCC0 (upkru_cnt) : U/S/M R/O count of PKRU updates (wrpkru + CSR writes)
 *
 * Linux-compatible LoomOS syscalls (RISC-V ABI):
 *   - SYS_pkey_mprotect = 288
 *   - SYS_pkey_alloc    = 289
 *   - SYS_pkey_free     = 290
 */

#ifndef ATROPOS_MPK_H
#define ATROPOS_MPK_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef PKEY_DISABLE_ACCESS
#define PKEY_DISABLE_ACCESS 0x1u
#endif
#ifndef PKEY_DISABLE_WRITE
#define PKEY_DISABLE_WRITE  0x2u
#endif

#define MPK_NUM_KEYS 16u
#define MPK_AD(k)    (1u << (2u * (uint32_t)(k)))
#define MPK_WD(k)    (1u << (2u * (uint32_t)(k) + 1u))
#define MPK_RW(k)    (0u)
#define MPK_RO(k)    MPK_WD(k)
#define MPK_NONE(k)  (MPK_AD(k) | MPK_WD(k))

#define ATROPOS_CSR_UPKRU     0x800
#define ATROPOS_CSR_UPKRU_CNT 0xCC0

#ifndef __NR_pkey_mprotect
#define __NR_pkey_mprotect 288
#endif
#ifndef __NR_pkey_alloc
#define __NR_pkey_alloc    289
#endif
#ifndef __NR_pkey_free
#define __NR_pkey_free     290
#endif

/* Write 32-bit PKRU via dedicated serializing `wrpkru rs1` instruction. */
static inline void wrpkru(uint32_t pkru) {
    uint64_t v = (uint64_t)pkru;
    __asm__ volatile(".insn r 0x0b, 0, 0x1b, x0, %0, x0" :: "r"(v) : "memory");
}

/* Read 32-bit PKRU via dedicated `rdpkru rd` instruction. */
static inline uint32_t rdpkru(void) {
    uint64_t v;
    __asm__ volatile(".insn r 0x0b, 0, 0x1c, %0, x0, x0" : "=r"(v) :: "memory");
    return (uint32_t)v;
}

/* Alternative CSR-based PKRU accessors (CSR 0x800 upkru). */
static inline void wrpkru_csr(uint32_t pkru) {
    uint64_t v = (uint64_t)pkru;
    __asm__ volatile("csrw 0x800, %0" :: "r"(v) : "memory");
}

static inline uint32_t rdpkru_csr(void) {
    uint64_t v;
    __asm__ volatile("csrr %0, 0x800" : "=r"(v));
    return (uint32_t)v;
}

/* Read hardware count of PKRU switches (CSR 0xCC0 upkru_cnt). */
static inline uint64_t mpk_get_wr_cnt(void) {
    uint64_t v;
    __asm__ volatile("csrr %0, 0xCC0" : "=r"(v));
    return v;
}

/* Convenience helpers matching glibc/Intel MPK API */
static inline uint32_t pkey_get(int pkey) {
    return (rdpkru() >> (2u * (uint32_t)pkey)) & 0x3u;
}

static inline void pkey_set(int pkey, uint32_t rights) {
    uint32_t shift = 2u * (uint32_t)pkey;
    uint32_t cur = rdpkru();
    uint32_t next = (cur & ~(0x3u << shift)) | ((rights & 0x3u) << shift);
    wrpkru(next);
}

/* Raw RISC-V syscall wrappers so callers do not depend on glibc >= 2.27 or musl headers. */
static inline long mpk_syscall4(long num, long a0, long a1, long a2, long a3) {
    register long r_a0 __asm__("a0") = a0;
    register long r_a1 __asm__("a1") = a1;
    register long r_a2 __asm__("a2") = a2;
    register long r_a3 __asm__("a3") = a3;
    register long r_a7 __asm__("a7") = num;
    __asm__ volatile("ecall"
                     : "+r"(r_a0)
                     : "r"(r_a1), "r"(r_a2), "r"(r_a3), "r"(r_a7)
                     : "memory");
    return r_a0;
}

static inline int mpk_pkey_alloc(unsigned int flags, unsigned int access_rights) {
    return (int)mpk_syscall4(__NR_pkey_alloc, (long)flags, (long)access_rights, 0, 0);
}

static inline int mpk_pkey_free(int pkey) {
    return (int)mpk_syscall4(__NR_pkey_free, (long)pkey, 0, 0, 0);
}

static inline int mpk_pkey_mprotect(void *addr, size_t len, int prot, int pkey) {
    return (int)mpk_syscall4(__NR_pkey_mprotect, (long)(uintptr_t)addr, (long)len, (long)prot, (long)pkey);
}

#ifndef ATROPOS_MPK_NO_POSIX_ALIASES
#define pkey_alloc(flags, rights)             mpk_pkey_alloc((flags), (rights))
#define pkey_free(pkey)                       mpk_pkey_free((pkey))
#define pkey_mprotect(addr, len, prot, pkey)  mpk_pkey_mprotect((addr), (len), (prot), (pkey))
#endif

#ifdef __cplusplus
}
#endif

#endif /* ATROPOS_MPK_H */
