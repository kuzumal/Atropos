#include <stdint.h>

/* Custom RISC-V MMP instructions (custom-0, opcode=0x0b):
 *   mmp.switch rs1, rs2 : funct7=0x1d, funct3=0, rd=0 (rs1=pdid, rs2=pmtb_pa)
 *   mmp.rdpdid rd       : funct7=0x1e, funct3=0, rs1=0, rs2=0
 *   mmp.flush  rs1      : funct7=0x1f, funct3=0, rs2=0, rd=0
 */
static inline void mmp_switch(uint16_t pdid, uint64_t pmtb_pa) {
    uint64_t id = (uint64_t)pdid;
    asm volatile(".insn r 0x0b, 0, 0x1d, x0, %0, %1" :: "r"(id), "r"(pmtb_pa) : "memory");
}

static inline uint16_t mmp_rdpdid(void) {
    uint64_t v;
    asm volatile(".insn r 0x0b, 0, 0x1e, %0, x0, x0" : "=r"(v) :: "memory");
    return (uint16_t)v;
}

static inline void mmp_flush(uint64_t arg) {
    asm volatile(".insn r 0x0b, 0, 0x1f, x0, %0, x0" :: "r"(arg) : "memory");
}

#define MMP_FLUSH_ALL         0ULL
#define MMP_FLUSH_PDID(id)    ((1ULL << 63) | ((uint64_t)(id) & 0xFFFFULL))

/* MMP CSR helpers */
static inline uint64_t csr_read(const uint64_t csr_unused) { (void)csr_unused; return 0; }
#define CSR_READ(num) ({ uint64_t __v; asm volatile("csrr %0, " #num : "=r"(__v)); __v; })
#define CSR_WRITE(num, val) do { uint64_t __v = (uint64_t)(val); asm volatile("csrw " #num ", %0" :: "r"(__v) : "memory"); } while (0)

#define MMP_CTL_EN       (1ULL << 0)
#define MMP_CTL_SUP_EN   (1ULL << 1)
#define MMP_CTL_EXEC_EN  (1ULL << 2)
#define MMP_CTL_USER_CFG (1ULL << 3)

/* MMP 2-bit permissions */
#define MMP_PERM_NONE 0ULL
#define MMP_PERM_R    1ULL
#define MMP_PERM_RW   2ULL
#define MMP_PERM_RWX  3ULL

/* Internal radix entry constructors */
static inline uint64_t mmp_uniform_entry(uint64_t perm) {
    return (perm & 3ULL) << 2; /* type = 00 */
}

static inline uint64_t mmp_ptr_entry(const void *next_tbl) {
    return ((uint64_t)next_tbl) | 1ULL; /* type = 01 */
}

/* Leaf 128B word-perm entry helpers (32 x 2-bit word perms) */
static inline uint64_t mmp_leaf_fill(uint64_t perm) {
    uint64_t v = 0;
    for (int i = 0; i < 32; i++) {
        v |= (perm & 3ULL) << (2 * i);
    }
    return v;
}

static inline void mmp_leaf_set_word(uint64_t *leaf_entry, int word_idx, uint64_t perm) {
    uint64_t mask = ~(3ULL << (2 * word_idx));
    *leaf_entry = (*leaf_entry & mask) | ((perm & 3ULL) << (2 * word_idx));
}

#define CAUSE_FETCH_AF       1ULL
#define CAUSE_ILLEGAL_INSN   2ULL
#define CAUSE_LOAD_AF        5ULL
#define CAUSE_STORE_AF       7ULL
#define CAUSE_USER_ECALL     8ULL
#define CAUSE_SUP_ECALL      9ULL

extern uint64_t enter_priv_mode(uint64_t target_prv, void (*fn)(uint64_t), uint64_t arg, uint64_t stack_top);
extern uint64_t noexec_helper(void);
extern char _user_stack_top[];
extern char _noexec_start[];

volatile uint64_t g_mode_ret = 0;

static volatile uint64_t g_expect_trap = 0;
static volatile uint64_t g_trap_seen = 0;
static volatile uint64_t g_trap_cause = 0;
static volatile uint64_t g_trap_tval = 0;

static inline void reset_trap(void) {
    g_trap_seen = 0;
    g_trap_cause = 0;
    g_trap_tval = 0;
    g_expect_trap = 1;
}

static inline void u_exit(uint64_t code) {
    register uint64_t a0 asm("a0") = code;
    asm volatile("ecall" :: "r"(a0) : "memory");
    __builtin_unreachable();
}

uint64_t m_trap_handler(uint64_t mcause, uint64_t mepc, uint64_t mtval, uint64_t *regs) {
    if (mcause == CAUSE_USER_ECALL || mcause == CAUSE_SUP_ECALL) {
        g_mode_ret = regs[4];
        return 1;
    }
    if (g_expect_trap) {
        g_trap_seen = 1;
        g_trap_cause = mcause;
        g_trap_tval = mtval;
        g_expect_trap = 0;
        if (mcause == CAUSE_FETCH_AF) {
            /* Return from faulting call via saved ra (regs[0]) */
            uint64_t ret_pc = regs[0];
            asm volatile("csrw mepc, %0" :: "r"(ret_pc));
        } else {
            uint64_t next_pc = mepc + 4;
            asm volatile("csrw mepc, %0" :: "r"(next_pc));
        }
        return 0;
    }
    g_mode_ret = 0x7EAD00ULL | (mcause & 0xFFULL);
    return 1;
}

/* Domain 1 & Domain 2 compressed radix Permissions Tables (4KiB aligned, leaf 256B aligned) */
static uint64_t d1_l0[512]   __attribute__((aligned(4096)));
static uint64_t d1_l1[512]   __attribute__((aligned(4096)));
static uint64_t d1_l2[512]   __attribute__((aligned(4096)));
static uint64_t d1_l3[512]   __attribute__((aligned(4096)));
static uint64_t d1_leaf[32]  __attribute__((aligned(256)));

static uint64_t d2_l0[512]   __attribute__((aligned(4096)));
static uint64_t d2_l1[512]   __attribute__((aligned(4096)));
static uint64_t d2_l2[512]   __attribute__((aligned(4096)));
static uint64_t d2_l3[512]   __attribute__((aligned(4096)));
static uint64_t d2_leaf[32]  __attribute__((aligned(256)));

/* Dedicated 4KiB test pages */
static volatile uint32_t word_page[1024] __attribute__((aligned(4096)));
static volatile uint64_t page_ro[512]    __attribute__((aligned(4096)));
static volatile uint64_t page_none[512]  __attribute__((aligned(4096)));

/* 40 distinct 4KiB pages at 0x80100000..0x80128000 for PLB capacity/eviction test (T8) */
#define EVICT_BASE 0x80100000ULL
static inline volatile uint64_t *evict_page(int idx) {
    return (volatile uint64_t *)(EVICT_BASE + ((uint64_t)idx << 12));
}

static void init_domain_tables(void) {
    /* Fill both domains with uniform RWX everywhere by default */
    for (int i = 0; i < 512; i++) {
        d1_l0[i] = mmp_uniform_entry(MMP_PERM_RWX);
        d1_l1[i] = mmp_uniform_entry(MMP_PERM_RWX);
        d1_l2[i] = mmp_uniform_entry(MMP_PERM_RWX);
        d1_l3[i] = mmp_uniform_entry(MMP_PERM_RWX);

        d2_l0[i] = mmp_uniform_entry(MMP_PERM_RWX);
        d2_l1[i] = mmp_uniform_entry(MMP_PERM_RWX);
        d2_l2[i] = mmp_uniform_entry(MMP_PERM_RWX);
        d2_l3[i] = mmp_uniform_entry(MMP_PERM_RWX);
    }
    for (int i = 0; i < 32; i++) {
        d1_leaf[i] = mmp_leaf_fill(MMP_PERM_RW);
        d2_leaf[i] = mmp_leaf_fill(MMP_PERM_RW);
    }

    /* Wire L0[0] -> L1, L1[2] (0x8000_0000) -> L2, L2[0] (0x8000_0000..0x801F_FFFF) -> L3 */
    d1_l0[0] = mmp_ptr_entry(d1_l1);
    d1_l1[2] = mmp_ptr_entry(d1_l2);
    d1_l2[0] = mmp_ptr_entry(d1_l3);

    d2_l0[0] = mmp_ptr_entry(d2_l1);
    d2_l1[2] = mmp_ptr_entry(d2_l2);
    d2_l2[0] = mmp_ptr_entry(d2_l3);

    /* Domain 1 coarse 4KiB compressed entries */
    uint64_t ro_idx   = (((uint64_t)page_ro)   >> 12) & 0x1FFULL;
    uint64_t none_idx = (((uint64_t)page_none) >> 12) & 0x1FFULL;
    uint64_t wp_idx   = (((uint64_t)word_page) >> 12) & 0x1FFULL;

    d1_l3[ro_idx]   = mmp_uniform_entry(MMP_PERM_R);
    d1_l3[none_idx] = mmp_uniform_entry(MMP_PERM_NONE);

    /* Domain 1 & Domain 2 word-granularity leaf table for word_page (4-byte words!) */
    d1_l3[wp_idx] = mmp_ptr_entry(d1_leaf);
    d2_l3[wp_idx] = mmp_ptr_entry(d2_leaf);

    /* Domain 1 word perms in first 128B block (d1_leaf[0]):
     *   word 0 (+0) : RW
     *   word 1 (+4) : R (read-only)
     *   word 2 (+8) : NONE (secret!)
     *   word 3 (+12): RW
     */
    mmp_leaf_set_word(&d1_leaf[0], 0, MMP_PERM_RW);
    mmp_leaf_set_word(&d1_leaf[0], 1, MMP_PERM_R);
    mmp_leaf_set_word(&d1_leaf[0], 2, MMP_PERM_NONE);
    mmp_leaf_set_word(&d1_leaf[0], 3, MMP_PERM_RW);

    /* Domain 2 (trusted vault) word perms in first 128B block (d2_leaf[0]):
     *   word 0 (+0) : RW
     *   word 1 (+4) : RW
     *   word 2 (+8) : RW (vault owns secret word 2!)
     *   word 3 (+12): NONE (cannot touch untrusted word 3!)
     */
    mmp_leaf_set_word(&d2_leaf[0], 0, MMP_PERM_RW);
    mmp_leaf_set_word(&d2_leaf[0], 1, MMP_PERM_RW);
    mmp_leaf_set_word(&d2_leaf[0], 2, MMP_PERM_RW);
    mmp_leaf_set_word(&d2_leaf[0], 3, MMP_PERM_NONE);

    /* T8: 40 eviction pages in Domain 1: even pages = RW, odd pages = RO */
    for (int i = 0; i < 40; i++) {
        uint64_t idx = (((uint64_t)evict_page(i)) >> 12) & 0x1FFULL;
        d1_l3[idx] = mmp_uniform_entry((i & 1) ? MMP_PERM_R : MMP_PERM_RW);
    }

    /* Seed initial data before enabling MMP */
    page_ro[0]   = 0xAABBCCDD11223344ULL;
    page_none[0] = 0x5566778899AABBCCULL;
    word_page[0] = 0x10101010u;
    word_page[1] = 0x20202020u;
    word_page[2] = 0x5EC4E700u; /* secret! */
    word_page[3] = 0x30303030u;
    for (int i = 0; i < 40; i++) {
        evict_page(i)[0] = 0xEE000000ULL + (uint64_t)i;
    }

    asm volatile("fence rw, rw" ::: "memory");
}

/* T1a: U-mode with USER_CFG=0 must trap IllegalInstruction on mutating MMP ops */
static void test_umode_locked(uint64_t arg) {
    (void)arg;
    if (mmp_rdpdid() != 0) u_exit(101);
    if (CSR_READ(0xCC0) != 0) u_exit(102);

    /* Mutating mmp.switch traps IllegalInstruction (2) when USER_CFG == 0 */
    reset_trap();
    mmp_switch(1, (uint64_t)d1_l0);
    if (!g_trap_seen || g_trap_cause != CAUSE_ILLEGAL_INSN) u_exit(103);

    /* Mutating mmp.flush traps IllegalInstruction (2) when USER_CFG == 0 */
    reset_trap();
    mmp_flush(MMP_FLUSH_ALL);
    if (!g_trap_seen || g_trap_cause != CAUSE_ILLEGAL_INSN) u_exit(104);

    /* Writing ummp_pdid CSR 0x801 traps IllegalInstruction (2) when USER_CFG == 0 */
    reset_trap();
    CSR_WRITE(0x801, 1);
    if (!g_trap_seen || g_trap_cause != CAUSE_ILLEGAL_INSN) u_exit(105);

    /* Writing R/O counter 0xCC0 always traps IllegalInstruction (2) */
    reset_trap();
    CSR_WRITE(0xCC0, 0);
    if (!g_trap_seen || g_trap_cause != CAUSE_ILLEGAL_INSN) u_exit(106);

    u_exit(0);
}

/* T2..T8: Full userspace MMP tests with EN=1, USER_CFG=1 */
static void test_umode_mmp(uint64_t arg) {
    (void)arg;
    volatile uint32_t tmp32;
    volatile uint64_t tmp64;

    /* T1b: Switch into Domain 1 from userspace via mmp.switch */
    mmp_switch(1, (uint64_t)d1_l0);
    if (mmp_rdpdid() != 1) u_exit(201);
    if (CSR_READ(0xCC3) < 1) u_exit(202); /* stat_dom_switch */

    /* T2: Compressed 4KiB entries (page_ro & page_none) */
    if (page_ro[0] != 0xAABBCCDD11223344ULL) u_exit(203);
    reset_trap();
    page_ro[0] = 0xBAD0ULL;
    if (!g_trap_seen || g_trap_cause != CAUSE_STORE_AF) u_exit(204);

    reset_trap();
    tmp64 = page_none[0];
    (void)tmp64;
    if (!g_trap_seen || g_trap_cause != CAUSE_LOAD_AF) u_exit(205);

    reset_trap();
    page_none[0] = 0xBAD1ULL;
    if (!g_trap_seen || g_trap_cause != CAUSE_STORE_AF) u_exit(206);

    if (CSR_READ(0xCC0) == 0) u_exit(207); /* stat_hit > 0 */
    if (CSR_READ(0xCC1) == 0) u_exit(208); /* stat_miss > 0 */
    if (CSR_READ(0xCC2) == 0) u_exit(209); /* stat_walk_loads > 0 */
    if (CSR_READ(0xCC5) != 3) u_exit(210); /* stat_fault == 3 */

    /* T3: 4-byte word granularity inside word_page[0..3]! */
    /* Word 0 (+0): RW */
    if (word_page[0] != 0x10101010u) u_exit(301);
    word_page[0] = 0x10101011u;
    if (word_page[0] != 0x10101011u) u_exit(302);

    /* Word 1 (+4): RO */
    if (word_page[1] != 0x20202020u) u_exit(303);
    reset_trap();
    word_page[1] = 0xBAD2u;
    if (!g_trap_seen || g_trap_cause != CAUSE_STORE_AF) u_exit(304);

    /* Word 2 (+8): NONE (secret word right between RO word 1 and RW word 3!) */
    reset_trap();
    tmp32 = word_page[2];
    (void)tmp32;
    if (!g_trap_seen || g_trap_cause != CAUSE_LOAD_AF) u_exit(305);

    reset_trap();
    word_page[2] = 0xBAD3u;
    if (!g_trap_seen || g_trap_cause != CAUSE_STORE_AF) u_exit(306);

    /* Word 3 (+12): RW */
    if (word_page[3] != 0x30303030u) u_exit(307);
    word_page[3] = 0x30303033u;
    if (word_page[3] != 0x30303033u) u_exit(308);

    /* T4: 64-bit ld/sd spanning adjacent 4-byte words! */
    volatile uint64_t *wp64 = (volatile uint64_t *)word_page;
    /* wp64[0] covers word 0 (RW) + word 1 (RO): 8B load OK, 8B store FAULTS! */
    uint64_t pair01 = wp64[0];
    if ((uint32_t)pair01 != 0x10101011u || (uint32_t)(pair01 >> 32) != 0x20202020u) u_exit(401);
    reset_trap();
    wp64[0] = 0xBAD4BAD4ULL;
    if (!g_trap_seen || g_trap_cause != CAUSE_STORE_AF) u_exit(402);

    /* wp64[1] covers word 2 (NONE) + word 3 (RW): 8B load FAULTS! */
    reset_trap();
    tmp64 = wp64[1];
    (void)tmp64;
    if (!g_trap_seen || g_trap_cause != CAUSE_LOAD_AF) u_exit(403);

    /* T5: Multi-domain PDID-tagged PLB coexistence (zero PLB flush on mmp.switch!) */
    mmp_switch(2, (uint64_t)d2_l0);
    if (mmp_rdpdid() != 2) u_exit(501);
    /* In Domain 2: word 2 (secret) is RW, word 3 is NONE! */
    if (word_page[2] != 0x5EC4E700u) u_exit(502);
    word_page[2] = 0x5EC4E799u;
    if (word_page[2] != 0x5EC4E799u) u_exit(503);
    reset_trap();
    tmp32 = word_page[3];
    (void)tmp32;
    if (!g_trap_seen || g_trap_cause != CAUSE_LOAD_AF) u_exit(504);

    /* Warm both domains in PLB, then ping-pong 10x and verify 0 new PLB misses! */
    mmp_switch(1, (uint64_t)d1_l0);
    if (word_page[3] != 0x30303033u) u_exit(505);
    mmp_switch(2, (uint64_t)d2_l0);
    if (word_page[2] != 0x5EC4E799u) u_exit(506);

    uint64_t miss_before = CSR_READ(0xCC1);
    uint64_t sw_before   = CSR_READ(0xCC3);
    for (int i = 0; i < 10; i++) {
        mmp_switch(1, (uint64_t)d1_l0);
        if (word_page[3] != 0x30303033u) u_exit(507);
        mmp_switch(2, (uint64_t)d2_l0);
        if (word_page[2] != 0x5EC4E799u) u_exit(508);
    }
    uint64_t miss_after = CSR_READ(0xCC1);
    uint64_t sw_after   = CSR_READ(0xCC3);
    if (miss_after != miss_before) u_exit(509); /* PDID-tagged PLB must have 0 misses! */
    if (sw_after != sw_before + 20) u_exit(510);

    /* T6: Selective VA flush (mmp.flush(va)) + PDID flush + full flush */
    mmp_switch(1, (uint64_t)d1_l0);
    /* Tighten word 0 in Domain 1 from RW -> RO in memory */
    mmp_leaf_set_word(&d1_leaf[0], 0, MMP_PERM_R);
    asm volatile("fence rw, rw" ::: "memory");
    /* Before flush: cached PLB entry still permits write to word 0 */
    word_page[0] = 0x10101022u;
    /* Flush ONLY word_page[0] for cur_pdid (1) */
    uint64_t fl_before = CSR_READ(0xCC4);
    mmp_flush((uint64_t)&word_page[0]);
    if (CSR_READ(0xCC4) != fl_before + 1) u_exit(601);
    /* Now read succeeds, write traps StoreAccessFault (7) */
    if (word_page[0] != 0x10101022u) u_exit(602);
    reset_trap();
    word_page[0] = 0xBAD5u;
    if (!g_trap_seen || g_trap_cause != CAUSE_STORE_AF) u_exit(603);
    /* Verify Domain 2's entry was NOT flushed by Domain 1's VA flush */
    mmp_switch(2, (uint64_t)d2_l0);
    uint64_t m2_before = CSR_READ(0xCC1);
    if (word_page[2] != 0x5EC4E799u) u_exit(604);
    if (CSR_READ(0xCC1) != m2_before) u_exit(605);
    /* Test PDID flush and full flush */
    mmp_flush(MMP_FLUSH_PDID(2));
    mmp_flush(MMP_FLUSH_ALL);
    if (CSR_READ(0xCC4) != fl_before + 3) u_exit(606);

    /* T7: Instruction fetch EXEC_EN enforcement */
    mmp_switch(1, (uint64_t)d1_l0);
    uint64_t noexec_idx = (((uint64_t)_noexec_start) >> 12) & 0x1FFULL;
    d1_l3[noexec_idx] = mmp_uniform_entry(MMP_PERM_RW); /* RW only, no X! */
    asm volatile("fence rw, rw" ::: "memory");
    mmp_flush(MMP_FLUSH_ALL);
    CSR_WRITE(0x800, MMP_CTL_EN | MMP_CTL_EXEC_EN); /* enable EXEC_EN in U-mode (USER_CFG=1) */

    reset_trap();
    (void)noexec_helper();
    if (!g_trap_seen || g_trap_cause != CAUSE_FETCH_AF) u_exit(701);

    /* Upgrade .noexec_code to RWX + selective flush -> succeeds! */
    d1_l3[noexec_idx] = mmp_uniform_entry(MMP_PERM_RWX);
    asm volatile("fence rw, rw" ::: "memory");
    mmp_flush((uint64_t)_noexec_start);
    if (noexec_helper() != 0x1234ULL) u_exit(702);
    CSR_WRITE(0x800, MMP_CTL_EN); /* disable EXEC_EN again */

    /* T8: PLB capacity (>32 entries) eviction & refill accuracy */
    for (int i = 0; i < 40; i++) {
        if (evict_page(i)[0] != 0xEE000000ULL + (uint64_t)i) u_exit(801);
    }
    /* Page 0 (even = RW) was evicted from 32-entry PLB -> refills and allows write */
    evict_page(0)[0] = 0xEE009999ULL;
    if (evict_page(0)[0] != 0xEE009999ULL) u_exit(802);
    /* Page 1 (odd = RO) was evicted -> refills and blocks write */
    reset_trap();
    evict_page(1)[0] = 0xBAD8ULL;
    if (!g_trap_seen || g_trap_cause != CAUSE_STORE_AF) u_exit(803);

    u_exit(0);
}

/* T9: S-mode unaffected when SUP_EN == 0 */
static void test_smode_exempt(uint64_t arg) {
    (void)arg;
    /* page_none is NONE in Domain 1, but SUP_EN == 0 so S-mode reads/writes freely */
    if (page_none[0] != 0x5566778899AABBCCULL) u_exit(901);
    page_none[0] = 0x5566778800000001ULL;
    if (page_none[0] != 0x5566778800000001ULL) u_exit(902);
    u_exit(0);
}

int main(void) {
    init_domain_tables();

    /* T1a: U-mode with USER_CFG == 0 */
    CSR_WRITE(0x5C0, 0);
    uint64_t rc = enter_priv_mode(0 /* PRV_U */, test_umode_locked, 0, (uint64_t)_user_stack_top);
    if (rc != 0) return (int)rc;

    /* T2..T8: Enable U-mode MMP + USER_CFG */
    CSR_WRITE(0x5C0, MMP_CTL_EN | MMP_CTL_USER_CFG);
    rc = enter_priv_mode(0 /* PRV_U */, test_umode_mmp, 0, (uint64_t)_user_stack_top);
    if (rc != 0) return (int)rc;

    /* T9: S-mode with SUP_EN == 0 */
    rc = enter_priv_mode(1 /* PRV_S */, test_smode_exempt, 0, (uint64_t)_user_stack_top);
    if (rc != 0) return (int)rc;

    return 0; /* ALL MMP TESTS PASSED! */
}
