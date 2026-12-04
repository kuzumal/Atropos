/*
 * Comprehensive Hardware Verification Suite for Fine-Grained Sub-Page Segment Isolation
 * on Rocket-Chip (8 Hardware Segment Registers + Protected Memory Segment Table Spill).
 *
 * Runs bare-metal on Verilator / FPGA in M-mode, dropping into U-mode and S-mode to test:
 *   Test 1: Direct setup & readback of all 8 hardware segment registers [base, len, perm]
 *   Test 2: Sub-page byte-granularity isolation within a SINGLE 4KB page (RO/RW/guard,
 *           1-byte OOB, straddling 8-byte access, speculative store kill check)
 *   Test 3: Instruction fetch (X) permission enforcement (jump to non-executable region)
 *   Test 4: Privilege security (USER_CFG=0 blocks U-mode writes; USER_CFG=1 allows U-mode
 *           writes while still blocking supervisor CSRs like ssegtbl_base)
 *   Test 5: Automatic hardware spill on >8 segments (12 total segments: 2 pinned + 10 data
 *           buffers => 4 entries spilled to protected memory segment table)
 *   Test 6: Transparent hardware memory segment table walk & swap-in-place refill across
 *           all 10 buffers (4 spilled + 6 resident) with 0 traps & constant tbl_len
 *   Test 7: Precise fault on unauthorized address while spill table is active (walk miss)
 *   Test 8: Fast 1-cycle teardown via SEG_CMD_CLEAR_ALL (zero PLB flush / PD-ID exhaustion)
 *   Test 9: S-mode enforcement when ssegctl.SUP_EN=1 (in-kernel threadlet isolation)
 */

#include <stdint.h>
#include "../../../loomOS/test/benchmark/segment/seg_iso.h"

extern char _text_start[], _text_end[];
extern char _noexec_start[], _noexec_end[];
extern char _user_stack_bottom[], _user_stack_top[];
extern uint64_t noexec_helper(void);
extern uint64_t enter_priv_mode(uint64_t target_prv, void (*fn)(uint64_t), uint64_t arg, uint64_t stack_top);

extern volatile uint64_t tohost;
extern volatile uint64_t fromhost;

/* Batched HTIF syscall console output (1 HTIF call per line/flush) */
static char htif_line_buf[256] __attribute__((aligned(64)));
static int htif_line_len = 0;

static void htif_flush(void) {
    static volatile uint64_t magic_mem[8] __attribute__((aligned(64)));
    if (htif_line_len <= 0) return;
    magic_mem[0] = 64; /* SYS_write */
    magic_mem[1] = 1;  /* stdout */
    magic_mem[2] = (uint64_t)htif_line_buf;
    magic_mem[3] = (uint64_t)htif_line_len;
    __asm__ __volatile__("fence rw, rw" ::: "memory");
    tohost = (uint64_t)magic_mem;
    while (fromhost == 0) {
        __asm__ __volatile__("" ::: "memory");
    }
    fromhost = 0;
    htif_line_len = 0;
}

static void htif_putc(char c) {
    htif_line_buf[htif_line_len++] = c;
    if (c == '\n' || htif_line_len >= (int)sizeof(htif_line_buf)) {
        htif_flush();
    }
}

static void kputs(const char *s) {
    while (*s) htif_putc(*s++);
}

static void kputhex(uint64_t v) {
    const char *hex = "0123456789abcdef";
    kputs("0x");
    for (int i = 60; i >= 0; i -= 4) {
        htif_putc(hex[(v >> i) & 0xF]);
    }
}

static void kputdec(uint64_t v) {
    char tmp[24];
    int n = 0;
    if (v == 0) { htif_putc('0'); return; }
    while (v > 0) { tmp[n++] = '0' + (v % 10); v /= 10; }
    while (n > 0) htif_putc(tmp[--n]);
}

/* Global state shared with M-mode trap handler */
volatile uint64_t g_mode_ret = 0;
volatile uint64_t g_expect_trap = 0;
volatile uint64_t g_last_cause = 0;
volatile uint64_t g_last_tval = 0;
volatile uint64_t g_last_epc = 0;
volatile uint64_t g_last_seg_fault_code = 0;
volatile uint64_t g_trap_count = 0;

/* Sub-page test objects ALL placed inside ONE single 4KB page! */
struct subpage_arena {
    uint8_t pad0[64];
    volatile uint64_t obj_ro[8];     /* 64 bytes: RO */
    uint8_t pad1[64];
    volatile uint64_t obj_rw1[8];    /* 64 bytes: RW */
    uint8_t pad2[64];
    volatile uint64_t obj_rw2[8];    /* 64 bytes: RW */
    uint8_t pad3[64];
    volatile uint64_t obj_secret[8]; /* 64 bytes: NO ACCESS (same 4KB page!) */
    uint8_t rest[4096 - 512];
} __attribute__((aligned(4096)));

static struct subpage_arena g_arena;

/* 10 separate sub-page buffers (each 64B, separated by 64B guards) for >8 segment spill tests */
struct spill_buffers {
    struct {
        volatile uint64_t data[8];   /* 64 bytes */
        volatile uint64_t guard[8];  /* 64 bytes unmapped guard */
    } slot[12];
} __attribute__((aligned(4096)));

static struct spill_buffers g_spill_bufs;

/* Protected in-memory segment table (64 entries x 32 bytes = 2048 bytes, 4KB aligned) */
static struct seg_table_entry g_seg_table[64] __attribute__((aligned(4096)));

#define CAUSE_FETCH_ACCESS   1
#define CAUSE_ILLEGAL_INSN   2
#define CAUSE_LOAD_ACCESS    5
#define CAUSE_STORE_ACCESS   7
#define CAUSE_ECALL_U        8
#define CAUSE_ECALL_S        9

/* Return 0 to resume U/S mode, 1 to return to M-mode caller */
uint64_t m_trap_handler(uint64_t mcause, uint64_t mepc, uint64_t mtval, uint64_t *regs) {
    /* ecall from U-mode or S-mode => normal completion of mode test */
    if (mcause == CAUSE_ECALL_U || mcause == CAUSE_ECALL_S) {
        g_mode_ret = regs[4]; /* saved a0 (offset 32 = regs[4]) */
        return 1;
    }

    g_trap_count++;
    g_last_cause = mcause;
    g_last_epc   = mepc;
    g_last_tval  = mtval;
    g_last_seg_fault_code = SEG_CTL_GET_FAULT(seg_sup_get_ctl());

    if (g_expect_trap == 1) {
        /* Advance past faulting 32-bit instruction and return to U/S mode */
        __asm__ __volatile__("csrw mepc, %0" :: "r"(mepc + 4));
        return 0;
    } else if (g_expect_trap == 2) {
        /* Abort back to M-mode caller cleanly (e.g. fetch fault where PC cannot advance) */
        g_mode_ret = 0xDEAD0000ULL | mcause;
        return 1;
    }

    /* Unexpected trap! Report and return failure */
    kputs("[FAIL] Unexpected trap! mcause=");
    kputdec(mcause);
    kputs(" mepc=");
    kputhex(mepc);
    kputs(" mtval=");
    kputhex(mtval);
    kputs(" seg_fault=");
    kputdec(g_last_seg_fault_code);
    kputs("\n");
    g_mode_ret = 0xBAD00000ULL | mcause;
    return 1;
}

static inline void u_exit(uint64_t code) {
    register uint64_t a0 __asm__("a0") = code;
    __asm__ __volatile__("ecall" :: "r"(a0) : "memory");
    __builtin_unreachable();
}

static void fail(int code, const char *msg) {
    kputs("[FAIL ");
    kputdec((uint64_t)code);
    kputs("] ");
    kputs(msg);
    kputs("\n");
    /* Exit directly via tohost */
    tohost = ((uint64_t)code << 1) | 1ULL;
    while (1) {}
}

/* ==========================================================================
 * U-mode test payloads
 * ========================================================================== */

static void u_test_subpage_valid(uint64_t arg) {
    (void)arg;
    /* Read RO object at exact start and end */
    uint64_t v0 = g_arena.obj_ro[0];
    uint64_t v7 = g_arena.obj_ro[7];
    /* Read/Write RW1 and RW2 at exact byte boundaries */
    volatile uint8_t *p1 = (volatile uint8_t *)g_arena.obj_rw1;
    p1[0]  = 0xAB;
    p1[63] = 0xCD;
    uint64_t w1 = ((uint64_t)p1[0] << 8) | p1[63];
    g_arena.obj_rw2[0] = v0 ^ 0x55AAULL;
    g_arena.obj_rw2[7] = v7 ^ 0xAA55ULL;
    uint64_t res = (w1 == 0xABCDULL && g_arena.obj_rw2[0] == (v0 ^ 0x55AAULL) &&
                    g_arena.obj_rw2[7] == (v7 ^ 0xAA55ULL)) ? 0 : 1;
    u_exit(res);
}

static void u_test_oob_before(uint64_t arg) {
    (void)arg;
    /* 1 byte BEFORE obj_rw1.base (inside pad1, same 4KB page) -> must fault! */
    volatile uint8_t *p = ((volatile uint8_t *)g_arena.obj_rw1) - 1;
    volatile uint8_t val = *p;
    u_exit(val + 1);
}

static void u_test_oob_after(uint64_t arg) {
    (void)arg;
    /* 1 byte AFTER obj_rw1.base + 64 (inside pad2, same 4KB page) -> must fault! */
    volatile uint8_t *p = ((volatile uint8_t *)g_arena.obj_rw1) + 64;
    volatile uint8_t val = *p;
    u_exit(val + 1);
}

static void u_test_straddle(uint64_t arg) {
    (void)arg;
    /* Segment length is 60 bytes: [base+0 .. base+60).
     * First verify 4-byte access at +56..+60 succeeds! */
    volatile uint32_t *p32 = (volatile uint32_t *)(((volatile uint8_t *)g_arena.obj_rw1) + 56);
    uint32_t ok = *p32;
    /* Now 8-byte aligned load at +56..+64 straddles past +60 -> must fault with mtval=base+56! */
    volatile uint64_t *p64 = (volatile uint64_t *)(((volatile uint8_t *)g_arena.obj_rw1) + 56);
    volatile uint64_t bad = *p64;
    u_exit((ok ^ bad) | 1);
}

static void u_test_write_ro(uint64_t arg) {
    (void)arg;
    /* Store to Read-Only obj_ro -> must fault and NOT modify memory! */
    g_arena.obj_ro[0] = 0xDEADBEEFULL;
    u_exit(0);
}

static void u_test_secret_same_page(uint64_t arg) {
    (void)arg;
    /* Load from obj_secret inside the SAME 4KB page -> must fault! */
    volatile uint64_t v = g_arena.obj_secret[0];
    u_exit(v);
}

static void u_test_noexec_jump(uint64_t arg) {
    (void)arg;
    uint64_t r = noexec_helper();
    u_exit(r);
}

static void u_test_user_csr_ro_check(uint64_t arg) {
    (void)arg;
    /* Reading usegbase0 and useg_stat_hit must succeed even when USER_CFG=0 */
    uint64_t b0 = 0, l0 = 0, p0 = 0;
    seg_user_read_slot(0, &b0, &l0, &p0);
    struct seg_stats st;
    seg_user_get_stats(&st);
    if (b0 != (uint64_t)_text_start || st.hit == 0) {
        u_exit(99);
    }
    /* Writing usegbase0 when USER_CFG=0 must trap with illegal instruction! */
    _seg_csrw(0x808, 0x12345678ULL);
    u_exit(0);
}

static void u_test_user_csr_rw_check(uint64_t arg) {
    (void)arg;
    /* With USER_CFG=1, user can insert a new segment via useg_cmd! */
    uint64_t st = seg_user_insert((uint64_t)g_arena.obj_rw2, 64, SEG_PERM_RW);
    if (st != 0) u_exit(88);
    uint64_t pat = 0x12345678ULL;
    g_arena.obj_rw2[0] = pat;
    if (g_arena.obj_rw2[0] != pat) u_exit(89);
    /* Attempting to write supervisor CSR ssegtbl_base (0x5C1) must STILL trap! */
    _seg_csrw(0x5C1, 0x1000ULL);
    u_exit(0);
}

static void u_test_spill_access_all_10(uint64_t rounds) {
    /* Touch ALL 10 buffers (only 6 fit in unpinned HW slots 2..7; 4 are in memory table!) */
    for (uint64_t r = 0; r < rounds; r++) {
        for (uint64_t i = 0; i < 10; i++) {
            uint64_t expected = 0x5A000000ULL | (i << 16) | r;
            g_spill_bufs.slot[i].data[0] = expected;
            g_spill_bufs.slot[i].data[7] = expected ^ 0xFFFFULL;
        }
        for (uint64_t i = 0; i < 10; i++) {
            uint64_t expected = 0x5A000000ULL | (i << 16) | r;
            if (g_spill_bufs.slot[i].data[0] != expected) u_exit(100 + i);
            if (g_spill_bufs.slot[i].data[7] != (expected ^ 0xFFFFULL)) u_exit(200 + i);
        }
    }
    u_exit(0);
}

static void u_test_spill_walk_fault(uint64_t arg) {
    (void)arg;
    /* Access unmapped guard region while spill table has 4 entries -> walker scans all 4, then faults! */
    volatile uint64_t bad = g_spill_bufs.slot[3].guard[0];
    u_exit(bad);
}

static void s_test_sup_mode(uint64_t arg) {
    (void)arg;
    /* Valid write to obj_rw1 in S-mode with SUP_EN=1 */
    g_arena.obj_rw1[0] = 0x77778888ULL;
    /* Invalid write to obj_ro in S-mode with SUP_EN=1 -> must fault! */
    g_arena.obj_ro[0] = 0x11112222ULL;
    u_exit(0);
}

/* Helper to set baseline code + stack pinned segments */
static void setup_code_and_stack(void) {
    seg_sup_clear_all();
    seg_sup_set_table((uint64_t)g_seg_table, 64);
    /* Slot 0 (pinned): code segment RX */
    seg_sup_set_slot(0, (uint64_t)_text_start, (uint64_t)(_text_end - _text_start),
                     SEG_PERM_RX | SEG_PERM_L);
    /* Slot 1 (pinned): user stack RW */
    seg_sup_set_slot(1, (uint64_t)_user_stack_bottom,
                     (uint64_t)(_user_stack_top - _user_stack_bottom),
                     SEG_PERM_RW | SEG_PERM_L);
}

int main(void) {
    kputs("\n=== Rocket-Chip 8-Slot Segment Isolation & Spill Table Test Suite ===\n");

    /* ------------------------------------------------------------------
     * TEST 1: All 8 hardware segment registers read/write verification
     * ------------------------------------------------------------------ */
    seg_sup_set_ctl(0);
    seg_sup_clear_all();
    for (unsigned i = 0; i < 8; i++) {
        uint64_t b = 0x10000000ULL + ((uint64_t)i << 12);
        uint64_t l = 64ULL * (i + 1);
        uint64_t p = SEG_PERM_V | SEG_PERM_R | ((i & 1) ? SEG_PERM_W : 0) | ((i & 2) ? SEG_PERM_X : 0);
        seg_sup_set_slot(i, b, l, p);
    }
    for (unsigned i = 0; i < 8; i++) {
        uint64_t b = 0, l = 0, p = 0;
        seg_user_read_slot(i, &b, &l, &p);
        uint64_t eb = 0x10000000ULL + ((uint64_t)i << 12);
        uint64_t el = 64ULL * (i + 1);
        uint64_t ep = SEG_PERM_V | SEG_PERM_R | ((i & 1) ? SEG_PERM_W : 0) | ((i & 2) ? SEG_PERM_X : 0);
        if (b != eb || l != el || p != ep) fail(1, "HW slot readback mismatch");
    }
    kputs("[PASS 1/9] 8 hardware segment registers [base, length, perm] read/write OK\n");

    /* ------------------------------------------------------------------
     * TEST 2: Sub-page byte-granularity isolation within a SINGLE 4KB page
     * ------------------------------------------------------------------ */
    g_arena.obj_ro[0]     = 0x1122334455667788ULL;
    g_arena.obj_ro[7]     = 0x99AABBCCDDEEFF00ULL;
    g_arena.obj_secret[0] = 0xFEEDFACECAFEBEEFULL;

    setup_code_and_stack();
    seg_sup_set_slot(2, (uint64_t)g_arena.obj_ro,  64, SEG_PERM_RO);
    seg_sup_set_slot(3, (uint64_t)g_arena.obj_rw1, 64, SEG_PERM_RW);
    seg_sup_set_slot(4, (uint64_t)g_arena.obj_rw2, 64, SEG_PERM_RW);
    seg_sup_set_ctl(SEG_CTL_EN);

    /* 2a: Valid accesses inside sub-page objects */
    g_expect_trap = 0;
    uint64_t r = enter_priv_mode(0, u_test_subpage_valid, 0, (uint64_t)_user_stack_top);
    if (r != 0) fail(20, "Valid sub-page accesses failed");

    /* 2b: 1-byte OOB before base */
    g_expect_trap = 2; g_trap_count = 0;
    enter_priv_mode(0, u_test_oob_before, 0, (uint64_t)_user_stack_top);
    if (g_trap_count != 1 || g_last_cause != CAUSE_LOAD_ACCESS ||
        g_last_tval != ((uint64_t)g_arena.obj_rw1 - 1) ||
        g_last_seg_fault_code != SEG_FAULT_LOAD_MISS)
        fail(21, "1-byte OOB before base did not fault accurately");

    /* 2c: 1-byte OOB after base+len */
    g_expect_trap = 2; g_trap_count = 0;
    enter_priv_mode(0, u_test_oob_after, 0, (uint64_t)_user_stack_top);
    if (g_trap_count != 1 || g_last_cause != CAUSE_LOAD_ACCESS ||
        g_last_tval != ((uint64_t)g_arena.obj_rw1 + 64) ||
        g_last_seg_fault_code != SEG_FAULT_LOAD_MISS)
        fail(22, "1-byte OOB after base+len did not fault accurately");

    /* 2d: Straddling 8-byte access past end of 60-byte segment */
    seg_sup_set_slot(3, (uint64_t)g_arena.obj_rw1, 60, SEG_PERM_RW);
    g_expect_trap = 2; g_trap_count = 0;
    enter_priv_mode(0, u_test_straddle, 0, (uint64_t)_user_stack_top);
    if (g_trap_count != 1 || g_last_cause != CAUSE_LOAD_ACCESS ||
        g_last_tval != ((uint64_t)g_arena.obj_rw1 + 56))
        fail(23, "Straddling 8-byte access past segment boundary did not fault");
    seg_sup_set_slot(3, (uint64_t)g_arena.obj_rw1, 64, SEG_PERM_RW);

    /* 2e: Write to Read-Only sub-page object + verify s1_kill prevented memory write */
    g_expect_trap = 2; g_trap_count = 0;
    enter_priv_mode(0, u_test_write_ro, 0, (uint64_t)_user_stack_top);
    if (g_trap_count != 1 || g_last_cause != CAUSE_STORE_ACCESS ||
        g_last_tval != (uint64_t)&g_arena.obj_ro[0] ||
        g_last_seg_fault_code != SEG_FAULT_STORE_PERM)
        fail(24, "Write to RO segment did not raise STORE_PERM fault");
    if (g_arena.obj_ro[0] != 0x1122334455667788ULL)
        fail(25, "Speculative store modified RO memory despite fault!");

    /* 2f: Access isolated sub-page object inside the SAME 4KB page */
    g_expect_trap = 2; g_trap_count = 0;
    enter_priv_mode(0, u_test_secret_same_page, 0, (uint64_t)_user_stack_top);
    if (g_trap_count != 1 || g_last_cause != CAUSE_LOAD_ACCESS ||
        g_last_tval != (uint64_t)&g_arena.obj_secret[0])
        fail(26, "Same-page secret object was not isolated!");

    kputs("[PASS 2/9] Sub-page byte-granularity isolation (RO/RW/OOB/straddle/same-page) OK\n");

    /* ------------------------------------------------------------------
     * TEST 3: Instruction fetch (X) permission enforcement
     * ------------------------------------------------------------------ */
    /* Map _noexec_start as RO (no X) and jump to noexec_helper -> must raise FETCH_ACCESS */
    seg_sup_set_slot(5, (uint64_t)_noexec_start, (uint64_t)(_noexec_end - _noexec_start), SEG_PERM_RO);
    g_expect_trap = 2; g_trap_count = 0;
    enter_priv_mode(0, u_test_noexec_jump, 0, (uint64_t)_user_stack_top);
    if (g_trap_count != 1 || g_last_cause != CAUSE_FETCH_ACCESS ||
        g_last_tval != (uint64_t)noexec_helper ||
        g_last_seg_fault_code != SEG_FAULT_EXEC_PERM)
        fail(30, "Jump to non-executable segment did not raise EXEC_PERM fetch fault");

    /* Now grant X permission and verify call succeeds! */
    seg_sup_set_slot(5, (uint64_t)_noexec_start, (uint64_t)(_noexec_end - _noexec_start), SEG_PERM_RX);
    g_expect_trap = 0;
    r = enter_priv_mode(0, u_test_noexec_jump, 0, (uint64_t)_user_stack_top);
    if (r != 0x1234) fail(31, "Executable segment call failed after granting X");

    kputs("[PASS 3/9] Instruction fetch (X) permission enforcement OK\n");

    /* ------------------------------------------------------------------
     * TEST 4: Privilege security (USER_CFG=0 vs USER_CFG=1)
     * ------------------------------------------------------------------ */
    setup_code_and_stack();
    seg_sup_set_ctl(SEG_CTL_EN); /* USER_CFG = 0 */
    g_expect_trap = 2; g_trap_count = 0;
    enter_priv_mode(0, u_test_user_csr_ro_check, 0, (uint64_t)_user_stack_top);
    if (g_trap_count != 1 || g_last_cause != CAUSE_ILLEGAL_INSN)
        fail(40, "U-mode write to usegbase0 was not blocked when USER_CFG=0");

    /* Enable USER_CFG=1: U-mode can insert segments via useg_cmd, but cannot touch ssegtbl_base */
    seg_sup_set_ctl(SEG_CTL_EN | SEG_CTL_TBL_EN | SEG_CTL_USER_CFG);
    g_expect_trap = 2; g_trap_count = 0;
    enter_priv_mode(0, u_test_user_csr_rw_check, 0, (uint64_t)_user_stack_top);
    if (g_trap_count != 1 || g_last_cause != CAUSE_ILLEGAL_INSN)
        fail(41, "U-mode write to supervisor ssegtbl_base was not blocked!");
    if (g_arena.obj_rw2[0] != 0x12345678ULL)
        fail(42, "U-mode direct segment insert (USER_CFG=1) did not work");

    kputs("[PASS 4/9] User CSR privilege enforcement (USER_CFG=0 & USER_CFG=1) OK\n");

    /* ------------------------------------------------------------------
     * TEST 5: Automatic hardware spill when >8 segments are inserted (12 total!)
     * ------------------------------------------------------------------ */
    seg_sup_set_ctl(SEG_CTL_TBL_EN); /* keep EN off while populating from M-mode */
    setup_code_and_stack();          /* occupies pinned slots 0 and 1 */
    _seg_csrw(0x5E0, 0); /* reset stat_hit */
    _seg_csrw(0x5E1, 0); /* reset stat_miss */
    _seg_csrw(0x5E2, 0); /* reset stat_refill */
    _seg_csrw(0x5E3, 0); /* reset stat_spill */
    _seg_csrw(0x5E4, 0); /* reset stat_fault */

    /* Insert 10 data buffers (64B each) via SEG_CMD_INSERT -> 6 fit in HW slots 2..7, 4 spill! */
    for (unsigned i = 0; i < 10; i++) {
        uint64_t st = seg_sup_insert((uint64_t)g_spill_bufs.slot[i].data, 64, SEG_PERM_RW);
        if (st != 0) fail(50, "SEG_CMD_INSERT failed unexpectedly");
        if (i < 6 && seg_sup_get_tbl_len() != 0) fail(51, "Spilled prematurely before 8 HW slots filled");
        if (i >= 6 && seg_sup_get_tbl_len() != (i - 5)) fail(52, "Spill table length mismatch on overflow");
    }
    struct seg_stats st5;
    seg_sup_get_stats(&st5);
    if (st5.tbl_len != 4 || st5.spill != 4) fail(53, "Expected exactly 4 spilled segments");
    /* Verify pinned slots 0 (code) and 1 (stack) were NEVER evicted! */
    uint64_t b0, l0, p0, b1, l1, p1;
    seg_user_read_slot(0, &b0, &l0, &p0);
    seg_user_read_slot(1, &b1, &l1, &p1);
    if (b0 != (uint64_t)_text_start || b1 != (uint64_t)_user_stack_bottom)
        fail(54, "Pinned HW slot 0 or 1 was evicted during spill!");

    kputs("[PASS 5/9] Hardware spill-to-memory on >8 segments (12 segs => 8 HW + 4 mem) OK\n");

    /* ------------------------------------------------------------------
     * TEST 6: Transparent hardware table walk & swap-in-place refill in U-mode
     * ------------------------------------------------------------------ */
    seg_sup_set_ctl(SEG_CTL_EN | SEG_CTL_TBL_EN);
    g_expect_trap = 0; g_trap_count = 0;
    r = enter_priv_mode(0, u_test_spill_access_all_10, 3, (uint64_t)_user_stack_top);
    if (r != 0 || g_trap_count != 0) fail(60, "Spilled segment transparent access failed");

    struct seg_stats st6;
    seg_sup_get_stats(&st6);
    if (st6.tbl_len != 4) fail(61, "Swap-in-place should keep tbl_len == 4 constant");
    if (st6.miss < 4 || st6.refill < 4) fail(62, "Expected hardware table walks & refills >= 4");
    if (st6.hit == 0) fail(63, "Expected non-zero hardware segment hits");

    /* Verify pinned slots 0 and 1 are STILL intact after multiple refills! */
    seg_user_read_slot(0, &b0, &l0, &p0);
    seg_user_read_slot(1, &b1, &l1, &p1);
    if (b0 != (uint64_t)_text_start || b1 != (uint64_t)_user_stack_bottom)
        fail(64, "Pinned HW slot 0 or 1 was evicted during walk refill!");

    kputs("[PASS 6/9] Hardware memory segment table walk & swap-in-place refill OK (hits=");
    kputdec(st6.hit);
    kputs(", misses=");
    kputdec(st6.miss);
    kputs(", refills=");
    kputdec(st6.refill);
    kputs(", spills=");
    kputdec(st6.spill);
    kputs(", tbl_len=");
    kputdec(st6.tbl_len);
    kputs(")\n");

    /* ------------------------------------------------------------------
     * TEST 7: Fault on unauthorized address while spill table is active
     * ------------------------------------------------------------------ */
    g_expect_trap = 2; g_trap_count = 0;
    uint64_t misses_before = st6.miss;
    enter_priv_mode(0, u_test_spill_walk_fault, 0, (uint64_t)_user_stack_top);
    if (g_trap_count != 1 || g_last_cause != CAUSE_LOAD_ACCESS ||
        g_last_tval != (uint64_t)&g_spill_bufs.slot[3].guard[0])
        fail(70, "Unauthorized access with active spill table did not fault cleanly");
    struct seg_stats st7;
    seg_sup_get_stats(&st7);
    if (st7.miss <= misses_before || st7.fault == 0)
        fail(71, "Expected table walk miss + fault counter increment");

    kputs("[PASS 7/9] Precise fault after memory segment table walk miss OK\n");

    /* ------------------------------------------------------------------
     * TEST 8: Fast teardown via SEG_CMD_CLEAR_ALL
     * ------------------------------------------------------------------ */
    seg_sup_set_ctl(0);
    seg_sup_clear_all();
    if (seg_sup_get_tbl_len() != 0) fail(80, "CLEAR_ALL did not reset tbl_len");
    for (unsigned i = 0; i < 8; i++) {
        uint64_t b = 1, l = 1, p = 1;
        seg_user_read_slot(i, &b, &l, &p);
        if (b != 0 || l != 0 || p != 0) fail(81, "CLEAR_ALL did not clear all 8 HW slots");
    }
    kputs("[PASS 8/9] Fast 1-cycle SEG_CMD_CLEAR_ALL teardown OK\n");

    /* ------------------------------------------------------------------
     * TEST 9: S-mode enforcement when SUP_EN=1 (in-kernel threadlet isolation)
     * ------------------------------------------------------------------ */
    setup_code_and_stack();
    seg_sup_set_slot(2, (uint64_t)g_arena.obj_ro,  64, SEG_PERM_RO);
    seg_sup_set_slot(3, (uint64_t)g_arena.obj_rw1, 64, SEG_PERM_RW);
    seg_sup_set_ctl(SEG_CTL_EN | SEG_CTL_SUP_EN);

    g_expect_trap = 2; g_trap_count = 0;
    enter_priv_mode(1 /* S-mode */, s_test_sup_mode, 0, (uint64_t)_user_stack_top);
    if (g_arena.obj_rw1[0] != 0x77778888ULL)
        fail(90, "Valid S-mode write failed with SUP_EN=1");
    if (g_trap_count != 1 || g_last_cause != CAUSE_STORE_ACCESS ||
        g_last_tval != (uint64_t)&g_arena.obj_ro[0])
        fail(91, "S-mode write to RO segment did not fault with SUP_EN=1");

    seg_sup_set_ctl(0);
    kputs("[PASS 9/9] S-mode segment enforcement (SUP_EN=1) OK\n");
    kputs("=== ALL 9/9 SEGMENT ISOLATION HARDWARE TESTS PASSED! ===\n");
    return 0;
}
