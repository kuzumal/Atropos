#include <stdint.h>

/* Custom RISC-V MPK instructions (custom-0, opcode=0x0b):
 *   wrpkru rs1 : funct7=0x1b, rs2=0, funct3=0, rd=0
 *   rdpkru rd  : funct7=0x1c, rs2=0, rs1=0, funct3=0
 */
static inline void mpk_wrpkru(uint32_t val) {
    uint64_t v = (uint64_t)val;
    asm volatile(".insn r 0x0b, 0, 0x1b, x0, %0, x0" :: "r"(v) : "memory");
}

static inline uint32_t mpk_rdpkru(void) {
    uint64_t v;
    asm volatile(".insn r 0x0b, 0, 0x1c, %0, x0, x0" : "=r"(v) :: "memory");
    return (uint32_t)v;
}

static inline uint64_t csr_read_upkru(void) {
    uint64_t v;
    asm volatile("csrr %0, 0x800" : "=r"(v));
    return v;
}

static inline void csr_write_upkru(uint64_t v) {
    asm volatile("csrw 0x800, %0" :: "r"(v) : "memory");
}

static inline uint64_t csr_read_upkru_cnt(void) {
    uint64_t v;
    asm volatile("csrr %0, 0xCC0" : "=r"(v));
    return v;
}

static inline void csr_write_upkru_cnt(uint64_t v) {
    asm volatile("csrw 0xCC0, %0" :: "r"(v) : "memory");
}

static inline uint64_t csr_read_spkru(void) {
    uint64_t v;
    asm volatile("csrr %0, 0x5C0" : "=r"(v));
    return v;
}

static inline void csr_write_spkru(uint64_t v) {
    asm volatile("csrw 0x5C0, %0" :: "r"(v) : "memory");
}

static inline void csr_write_spkru_cnt(uint64_t v) {
    asm volatile("csrw 0x5E0, %0" :: "r"(v) : "memory");
}

#define MPK_AD(k) (1u << (2u * (k)))
#define MPK_WD(k) (1u << (2u * (k) + 1u))

/* Sv48 PTE bit definitions */
#define PTE_V    (1ULL << 0)
#define PTE_R    (1ULL << 1)
#define PTE_W    (1ULL << 2)
#define PTE_X    (1ULL << 3)
#define PTE_U    (1ULL << 4)
#define PTE_G    (1ULL << 5)
#define PTE_A    (1ULL << 6)
#define PTE_D    (1ULL << 7)
#define PTE_PKEY(k) (((uint64_t)((k) & 0xF)) << 59)
#define PTE_BAD_BIT63 (1ULL << 63)

#define SATP_MODE_SV48 (9ULL << 60)

#define CAUSE_ILLEGAL_INSN   2ULL
#define CAUSE_USER_ECALL     8ULL
#define CAUSE_SUP_ECALL      9ULL
#define CAUSE_LOAD_PF       13ULL
#define CAUSE_STORE_PF      15ULL

extern uint64_t enter_priv_mode(uint64_t target_prv, void (*fn)(uint64_t), uint64_t arg, uint64_t stack_top);
extern uint64_t noexec_helper(void);
extern char _user_stack_top[];
extern char _noexec_start[];

volatile uint64_t g_mode_ret = 0;

/* Trap recording state */
static volatile uint64_t g_expect_trap = 0;
static volatile uint64_t g_trap_seen = 0;
static volatile uint64_t g_trap_cause = 0;
static volatile uint64_t g_trap_tval = 0;
static volatile uint64_t g_trap_epc = 0;

/* Sv48 page tables (4-level, 4KiB aligned) */
static uint64_t pt_l3[512] __attribute__((aligned(4096)));
static uint64_t pt_l2[512] __attribute__((aligned(4096)));
static uint64_t pt_l1[512] __attribute__((aligned(4096)));
static uint64_t pt_l0[512] __attribute__((aligned(4096)));

/* Dedicated 4KiB test pages (all inside [0x80000000, 0x80200000)) */
static volatile uint64_t page_k0[512]      __attribute__((aligned(4096)));
static volatile uint64_t page_k1[512]      __attribute__((aligned(4096)));
static volatile uint64_t page_k2[512]      __attribute__((aligned(4096)));
static volatile uint64_t page_k15[512]     __attribute__((aligned(4096)));
static volatile uint64_t page_sup[512]     __attribute__((aligned(4096)));
static volatile uint64_t page_bad_rsv[512] __attribute__((aligned(4096)));
/* 48 distinct pages for L2TLB PKEY preservation test (evicts 32-entry L1 DTLB),
 * placed at fixed DRAM range 0x80100000..0x80130000 (inside Sv48 mapped [0x80000000, 0x80200000))
 * so .bss stays tiny and fast to clear in Verilator. */
#define PAGE_L2_BASE 0x80100000ULL
static inline volatile uint64_t *page_l2_ptr(int idx) {
    return (volatile uint64_t *)(PAGE_L2_BASE + ((uint64_t)idx << 12));
}

static inline void reset_trap_state(void) {
    g_trap_seen = 0;
    g_trap_cause = 0;
    g_trap_tval = 0;
    g_trap_epc = 0;
    g_expect_trap = 1;
}

static inline void u_exit(uint64_t code) {
    register uint64_t a0 asm("a0") = code;
    asm volatile("ecall" :: "r"(a0) : "memory");
    __builtin_unreachable();
}

/* M-mode trap handler called from start.S */
uint64_t m_trap_handler(uint64_t mcause, uint64_t mepc, uint64_t mtval, uint64_t *regs) {
    if (mcause == CAUSE_USER_ECALL || mcause == CAUSE_SUP_ECALL) {
        g_mode_ret = regs[4]; /* saved a0 at offset 32 = regs[4] */
        return 1; /* return to M-mode caller */
    }
    if (g_expect_trap) {
        g_trap_seen = 1;
        g_trap_cause = mcause;
        g_trap_tval = mtval;
        g_trap_epc = mepc;
        g_expect_trap = 0;
        /* Skip faulting 32-bit instruction */
        uint64_t next_pc = mepc + 4;
        asm volatile("csrw mepc, %0" :: "r"(next_pc));
        return 0; /* resume */
    }
    /* Unexpected trap: abort back to M-mode with distinctive positive error code */
    g_mode_ret = 0x7EAD00ULL | (mcause & 0xFFULL);
    return 1;
}

static inline uint64_t make_pte_ptr(void *next_table) {
    uint64_t pa = (uint64_t)next_table;
    return ((pa >> 12) << 10) | PTE_V;
}

static inline uint64_t make_pte_leaf(uint64_t pa, uint64_t flags, uint64_t pkey) {
    return ((pa >> 12) << 10) | flags | PTE_PKEY(pkey);
}

static void set_page_pte(const void *va_ptr, uint64_t flags, uint64_t pkey, uint64_t extra_bits) {
    uint64_t va = (uint64_t)va_ptr;
    uint64_t idx = (va - 0x80000000ULL) >> 12;
    pt_l0[idx] = make_pte_leaf(va, flags, pkey) | extra_bits;
}

static void setup_sv48_pagetables(void) {
    for (int i = 0; i < 512; i++) {
        pt_l3[i] = 0;
        pt_l2[i] = 0;
        pt_l1[i] = 0;
        uint64_t pa = 0x80000000ULL + ((uint64_t)i << 12);
        pt_l0[i] = make_pte_leaf(pa, PTE_V | PTE_R | PTE_W | PTE_X | PTE_U | PTE_A | PTE_D, 0);
    }
    /* VA 0x8000_0000: VPN[3]=0, VPN[2]=2, VPN[1]=0 */
    pt_l3[0] = make_pte_ptr(pt_l2);
    pt_l2[2] = make_pte_ptr(pt_l1);
    pt_l1[0] = make_pte_ptr(pt_l0);

    /* Tag dedicated test pages with specific PKEYs */
    set_page_pte((const void *)page_k0,  PTE_V | PTE_R | PTE_W | PTE_U | PTE_A | PTE_D, 0,  0);
    set_page_pte((const void *)page_k1,  PTE_V | PTE_R | PTE_W | PTE_U | PTE_A | PTE_D, 1,  0);
    set_page_pte((const void *)page_k2,  PTE_V | PTE_R | PTE_W | PTE_U | PTE_A | PTE_D, 2,  0);
    set_page_pte((const void *)page_k15, PTE_V | PTE_R | PTE_W | PTE_U | PTE_A | PTE_D, 15, 0);
    /* Supervisor-only page (U=0) tagged with pkey=1 */
    set_page_pte((const void *)page_sup, PTE_V | PTE_R | PTE_W | PTE_A | PTE_D,         1,  0);
    /* Executable user code page (.noexec_code) tagged with pkey=3 */
    set_page_pte((const void *)_noexec_start, PTE_V | PTE_R | PTE_W | PTE_X | PTE_U | PTE_A | PTE_D, 3, 0);
    /* 48 pages tagged with pkey=7 for L2TLB preservation test */
    for (int i = 0; i < 48; i++) {
        set_page_pte((const void *)page_l2_ptr(i), PTE_V | PTE_R | PTE_W | PTE_U | PTE_A | PTE_D, 7, 0);
    }
    /* Invalid non-PKEY reserved bit 63 set */
    set_page_pte((const void *)page_bad_rsv, PTE_V | PTE_R | PTE_W | PTE_U | PTE_A | PTE_D, 0, PTE_BAD_BIT63);

    uint64_t satp_val = SATP_MODE_SV48 | (((uint64_t)pt_l3) >> 12);
    asm volatile("csrw satp, %0" :: "r"(satp_val) : "memory");
    asm volatile("sfence.vma" ::: "memory");
}

/* ---------- U-mode Tests ---------- */
static void test_umode_all(uint64_t arg) {
    (void)arg;
    uint64_t tmp;

    /* T1: Reset state & wrpkru/rdpkru/upkru/upkru_cnt CSR interface */
    if (mpk_rdpkru() != 0) u_exit(101);
    if (csr_read_upkru() != 0) u_exit(102);
    if (csr_read_upkru_cnt() != 0) u_exit(103);

    mpk_wrpkru(0x5555AAAAu);
    if (mpk_rdpkru() != 0x5555AAAAu) u_exit(104);
    if (csr_read_upkru() != 0x5555AAAAu) u_exit(105);
    if (csr_read_upkru_cnt() != 1) u_exit(106);

    /* Back-to-back wrpkru -> rdpkru bypass / serialization (T10) */
    mpk_wrpkru(0xA5A55A5Au);
    uint32_t rb = mpk_rdpkru();
    if ((rb ^ 0xA5A55A5Au) != 0) u_exit(107);
    if (csr_read_upkru_cnt() != 2) u_exit(108);

    csr_write_upkru(0x12345678ULL);
    if (mpk_rdpkru() != 0x12345678u) u_exit(109);
    if (csr_read_upkru_cnt() != 3) u_exit(110);

    /* Writing R/O 0xCC0 in U-mode must trap IllegalInstruction (2) */
    reset_trap_state();
    csr_write_upkru_cnt(0);
    if (!g_trap_seen || g_trap_cause != CAUSE_ILLEGAL_INSN) u_exit(111);

    /* Accessing S-mode 0x5C0 in U-mode must trap IllegalInstruction (2) */
    reset_trap_state();
    (void)csr_read_spkru();
    if (!g_trap_seen || g_trap_cause != CAUSE_ILLEGAL_INSN) u_exit(112);

    /* T2: With PKRU=0, all user pages (k0, k1, k2, k15) are R/W */
    mpk_wrpkru(0);
    page_k0[0]  = 0x11110000ULL;
    page_k1[0]  = 0x22220000ULL;
    page_k2[0]  = 0x33330000ULL;
    page_k15[0] = 0x44440000ULL;
    if (page_k0[0] != 0x11110000ULL) u_exit(201);
    if (page_k1[0] != 0x22220000ULL) u_exit(202);
    if (page_k2[0] != 0x33330000ULL) u_exit(203);
    if (page_k15[0] != 0x44440000ULL) u_exit(204);

    /* T3: AD[1]=1 (NO sfence.vma! TLB entries already cached!) */
    mpk_wrpkru(MPK_AD(1));
    /* Load to pkey=1 traps LoadPageFault (13) */
    reset_trap_state();
    tmp = page_k1[0];
    (void)tmp;
    if (!g_trap_seen || g_trap_cause != CAUSE_LOAD_PF || g_trap_tval != (uint64_t)&page_k1[0]) u_exit(301);

    /* Store to pkey=1 traps StorePageFault (15) */
    reset_trap_state();
    page_k1[0] = 0xBAD1ULL;
    if (!g_trap_seen || g_trap_cause != CAUSE_STORE_PF || g_trap_tval != (uint64_t)&page_k1[0]) u_exit(302);

    /* Other keys (0, 2, 15) unaffected */
    page_k0[1] = 0xCAFE0001ULL;
    page_k2[1] = 0xCAFE0002ULL;
    page_k15[1] = 0xCAFE0015ULL;
    if (page_k0[1] != 0xCAFE0001ULL || page_k2[1] != 0xCAFE0002ULL || page_k15[1] != 0xCAFE0015ULL) u_exit(303);

    /* Re-enable key 1 immediately with wrpkru(0) (NO sfence.vma!) */
    mpk_wrpkru(0);
    if (page_k1[0] != 0x22220000ULL) u_exit(304);
    page_k1[0] = 0x22220001ULL;
    if (page_k1[0] != 0x22220001ULL) u_exit(305);

    /* T4: WD[2]=1 (read allowed, write blocked) */
    mpk_wrpkru(MPK_WD(2));
    if (page_k2[0] != 0x33330000ULL) u_exit(401);
    reset_trap_state();
    page_k2[0] = 0xBAD2ULL;
    if (!g_trap_seen || g_trap_cause != CAUSE_STORE_PF || g_trap_tval != (uint64_t)&page_k2[0]) u_exit(402);
    mpk_wrpkru(0);
    if (page_k2[0] != 0x33330000ULL) u_exit(403);
    page_k2[0] = 0x33330002ULL;
    if (page_k2[0] != 0x33330002ULL) u_exit(404);

    /* T5: Key 15 (MSB PKEY 0xF) WD & AD */
    mpk_wrpkru(MPK_WD(15));
    if (page_k15[0] != 0x44440000ULL) u_exit(501);
    reset_trap_state();
    page_k15[0] = 0xBAD15ULL;
    if (!g_trap_seen || g_trap_cause != CAUSE_STORE_PF) u_exit(502);

    mpk_wrpkru(MPK_AD(15));
    reset_trap_state();
    tmp = page_k15[0];
    (void)tmp;
    if (!g_trap_seen || g_trap_cause != CAUSE_LOAD_PF) u_exit(503);
    mpk_wrpkru(0);

    /* T6: Instruction fetch (ITLB) unaffected by AD/WD on pkey=3 */
    mpk_wrpkru(MPK_AD(3) | MPK_WD(3));
    /* Data load from _noexec_start (pkey=3) must trap LoadPageFault (13) */
    reset_trap_state();
    tmp = *(volatile uint8_t *)_noexec_start;
    (void)tmp;
    if (!g_trap_seen || g_trap_cause != CAUSE_LOAD_PF) u_exit(601);
    /* Instruction fetch/execute of noexec_helper() in that same pkey=3 page MUST succeed! */
    if (noexec_helper() != 0x1234ULL) u_exit(602);
    mpk_wrpkru(0);

    /* T8: L2TLB 4-bit PKEY preservation across L1 DTLB eviction */
    /* Populate all 48 pages (pkey=7) into L2TLB; evicts page_l2[0..15] from 32-entry L1 DTLB */
    for (int i = 0; i < 48; i++) {
        page_l2_ptr(i)[0] = 0x77000000ULL + (uint64_t)i;
    }
    /* Now enable AD[7] without sfence.vma and access page_l2[0] (L1 miss -> L2TLB hit refill!) */
    mpk_wrpkru(MPK_AD(7));
    reset_trap_state();
    tmp = page_l2_ptr(0)[0];
    (void)tmp;
    if (!g_trap_seen || g_trap_cause != CAUSE_LOAD_PF || g_trap_tval != (uint64_t)&page_l2_ptr(0)[0]) u_exit(801);

    /* Switch to WD[7]: L2TLB refill of page_l2[1] allows read, blocks write */
    mpk_wrpkru(MPK_WD(7));
    if (page_l2_ptr(1)[0] != 0x77000001ULL) u_exit(802);
    reset_trap_state();
    page_l2_ptr(1)[0] = 0xBAD7ULL;
    if (!g_trap_seen || g_trap_cause != CAUSE_STORE_PF || g_trap_tval != (uint64_t)&page_l2_ptr(1)[0]) u_exit(803);
    mpk_wrpkru(0);

    /* T9: Non-PKEY reserved PTE bit 63 still faults LoadPageFault (13) */
    reset_trap_state();
    tmp = page_bad_rsv[0];
    (void)tmp;
    if (!g_trap_seen || g_trap_cause != CAUSE_LOAD_PF) u_exit(901);

    u_exit(0);
}

/* ---------- S-mode Tests (T7) ---------- */
static void test_smode_all(uint64_t arg) {
    (void)arg;
    uint64_t tmp;

    /* Set sstatus.SUM = 1 (bit 18) so S-mode may access U=1 pages */
    asm volatile("csrs sstatus, %0" :: "r"(1ULL << 18) : "memory");

    /* Verify S-mode CSR alias 0x5C0 works and updates PKRU */
    csr_write_spkru(MPK_AD(1));
    if (mpk_rdpkru() != MPK_AD(1)) u_exit(701);

    /* Supervisor page (U=0) with pkey=1 MUST remain accessible despite AD[1]=1 */
    page_sup[0] = 0x50501234ULL;
    if (page_sup[0] != 0x50501234ULL) u_exit(702);

    /* User page (U=1) with pkey=1 MUST fault even in S-mode with SUM=1 when AD[1]=1 */
    reset_trap_state();
    tmp = page_k1[0];
    (void)tmp;
    if (!g_trap_seen || g_trap_cause != CAUSE_LOAD_PF || g_trap_tval != (uint64_t)&page_k1[0]) u_exit(703);

    /* Clearing PKRU immediately restores S-mode SUM=1 access to page_k1 */
    mpk_wrpkru(0);
    if (page_k1[0] != 0x22220001ULL) u_exit(704);

    /* S-mode can reset spkru_cnt (0x5E0) */
    csr_write_spkru_cnt(0);
    if (csr_read_upkru_cnt() != 0) u_exit(705);

    u_exit(0);
}

int main(void) {
    /* Initialize Sv48 page tables with MPK PKEY bits [62:59] */
    setup_sv48_pagetables();

    /* Run U-mode MPK test suite (T1..T6, T8..T10) */
    uint64_t rc = enter_priv_mode(0 /* PRV_U */, test_umode_all, 0, (uint64_t)_user_stack_top);
    if (rc != 0) return (int)rc;

    /* For S-mode test (T7): RISC-V forbids S-mode instruction fetch from U=1 pages.
     * Re-tag all pages to U=0 (supervisor) EXCEPT page_k1 which stays U=1, pkey=1. */
    for (int i = 0; i < 512; i++) {
        uint64_t pa = 0x80000000ULL + ((uint64_t)i << 12);
        pt_l0[i] = make_pte_leaf(pa, PTE_V | PTE_R | PTE_W | PTE_X | PTE_A | PTE_D, 0);
    }
    set_page_pte((const void *)page_sup, PTE_V | PTE_R | PTE_W | PTE_A | PTE_D,         1, 0);
    set_page_pte((const void *)page_k1,  PTE_V | PTE_R | PTE_W | PTE_U | PTE_A | PTE_D, 1, 0);
    asm volatile("sfence.vma" ::: "memory");

    /* Run S-mode MPK test suite (T7) */
    rc = enter_priv_mode(1 /* PRV_S */, test_smode_all, 0, (uint64_t)_user_stack_top);
    if (rc != 0) return (int)rc;

    return 0; /* PASS! */
}
