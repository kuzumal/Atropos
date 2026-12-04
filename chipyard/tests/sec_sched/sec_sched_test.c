/*
 * AtroposV2 Temporal Security Scheduling Hardware Verification Suite (Verilator).
 *
 * Verifies all 4 temporal security mechanisms on Rocket-Chip:
 *   Test 1: Move Semantic (register, overlap/non-overlap/owner checks, release, counters)
 *   Test 2: Move Semantic + Spilled Segments (walks SegmentUnit spill table on >8 segs)
 *   Test 3: LLC-Backed Coherent Move/Reentry Table (write-through, epoch bump, refill, 1-cycle cache hits)
 *   Test 4: Reentry Control (occupied owner across preemptions + temporal cooldown window)
 *   Test 5: Explicit `btb.flush` instruction (0x3400000b) in M-mode & U-mode + stat_btb_flush
 *   Test 6: Non-Return Call Mitigation (U-mode infinite loop preempted via breakpoint trap)
 *   Test 7: Watchdog Privilege Hardening (U-mode cannot disarm XCALL or write usec_xcall_budget)
 *   Test 8: Cooperative Cross-Boundary Return (normal exit disarms watchdog cleanly, 0 false traps)
 */

#include <stdint.h>
#include "../../../loomOS/test/benchmark/segment/sec_sched.h"

extern char _text_start[], _text_end[];
extern char _user_stack_bottom[], _user_stack_top[];
extern uint64_t enter_priv_mode(uint64_t target_prv, void (*fn)(uint64_t), uint64_t arg, uint64_t stack_top);

extern volatile uint64_t tohost;
extern volatile uint64_t fromhost;

static char htif_line_buf[256] __attribute__((aligned(64)));
static int htif_line_len = 0;

static void htif_flush(void) {
    static volatile uint64_t magic_mem[8] __attribute__((aligned(64)));
    if (htif_line_len <= 0) return;
    magic_mem[0] = 64;
    magic_mem[1] = 1;
    magic_mem[2] = (uint64_t)htif_line_buf;
    magic_mem[3] = (uint64_t)htif_line_len;
    __asm__ __volatile__("fence rw, rw" ::: "memory");
    tohost = (uint64_t)magic_mem;
    while (fromhost == 0) { __asm__ __volatile__("" ::: "memory"); }
    fromhost = 0;
    htif_line_len = 0;
}

static void htif_putc(char c) {
    htif_line_buf[htif_line_len++] = c;
    if (c == '\n' || htif_line_len >= (int)sizeof(htif_line_buf)) htif_flush();
}
static void kputs(const char *s) { while (*s) htif_putc(*s++); }
static void kputdec(uint64_t v) {
    char tmp[24]; int n = 0;
    if (v == 0) { htif_putc('0'); return; }
    while (v > 0) { tmp[n++] = '0' + (v % 10); v /= 10; }
    while (n > 0) htif_putc(tmp[--n]);
}
static void kputhex(uint64_t v) {
    const char *hex = "0123456789abcdef";
    kputs("0x");
    for (int i = 60; i >= 0; i -= 4) htif_putc(hex[(v >> i) & 0xF]);
}

volatile uint64_t g_mode_ret = 0;
volatile uint64_t g_expect_trap = 0;
volatile uint64_t g_last_cause = 0;
volatile uint64_t g_last_tval = 0;
volatile uint64_t g_last_epc = 0;
volatile uint64_t g_trap_count = 0;

/* Protected physical tables */
static struct seg_table_entry g_seg_spill_tbl[32] __attribute__((aligned(4096)));
static volatile uint64_t g_llc_sec_tbl[512] __attribute__((aligned(4096)));

uint64_t m_trap_handler(uint64_t mcause, uint64_t mepc, uint64_t mtval, uint64_t *regs) {
    /* U-mode / S-mode normal return via ecall(0xDEAD) */
    if ((mcause == 8 || mcause == 9) && regs[4] == 0xDEADULL) {
        g_mode_ret = regs[5];
        return 1;
    }
    g_trap_count++;
    g_last_cause = mcause;
    g_last_epc = mepc;
    g_last_tval = mtval;
    if (g_expect_trap) {
        return 1; /* return to M-mode test harness */
    }
    kputs("[UNEXPECTED TRAP] mcause="); kputdec(mcause);
    kputs(" mepc="); kputhex(mepc);
    kputs(" mtval="); kputhex(mtval); kputs("\n");
    return 1;
}

static void u_return(uint64_t val) {
    register uint64_t a0 __asm__("a0") = 0xDEADULL;
    register uint64_t a1 __asm__("a1") = val;
    __asm__ __volatile__("ecall" :: "r"(a0), "r"(a1) : "memory");
    for (;;) {}
}

/* U-mode test payloads */
static void u_btb_flush_fn(uint64_t arg) {
    volatile uint64_t acc = 0;
    for (uint64_t i = 0; i < arg; i++) {
        if (i & 1) acc += 3;
        else acc += 1;
        sec_btb_flush();
    }
    u_return(acc);
}

static void u_infinite_loop_fn(uint64_t arg) {
    volatile uint64_t x = arg;
    for (;;) {
        x++;
    }
}

static void u_try_disarm_then_loop_fn(uint64_t arg) {
    /* Even with USER_CFG=1, hardware MUST ignore U-mode XCALL_EXIT! */
    (void)sec_user_exec(SEC_CMD_XCALL_EXIT, 0, 0, 0);
    volatile uint64_t x = arg;
    for (;;) {
        x++;
    }
}

static void u_try_write_budget_fn(uint64_t arg) {
    (void)arg;
    /* Must trap with IllegalInstruction (mcause=2) */
    _seg_csrw(0x826, 999999ULL);
    u_return(0xBAD);
}

static void u_cooperative_xcall_fn(uint64_t arg) {
    volatile uint64_t s = 0;
    for (uint64_t i = 0; i < arg; i++) s += i;
    u_return(s);
}

static int fail(int tc, const char *msg) {
    kputs("FAIL [Test "); kputdec(tc); kputs("]: "); kputs(msg); kputs("\n");
    return tc;
}

int main(void) {
    struct sec_sched_stats st;
    uint64_t status;

    kputs("=== AtroposV2 Temporal Security Scheduling Verification Suite ===\n");

    /* Reset all state */
    seg_sup_set_ctl(0);
    seg_sup_clear_all();
    sec_sup_set_ctl(0);
    sec_sup_set_tbl_base(0);
    sec_sup_exec(SEC_CMD_MOVE_CLEAR, 0, 0, 0);
    sec_sup_exec(SEC_CMD_ENTRY_CLEAR, 0, 0, 0);
    sec_sup_exec(SEC_CMD_CLEAR_STATUS, 0, 0, 0);
    sec_sup_exec(SEC_CMD_RESET_STATS, 0, 0, 0);

    /* -----------------------------------------------------------------------
     * Test 1: Move Semantic (local MoveCache overlap / non-overlap / owner)
     * ----------------------------------------------------------------------- */
    sec_sup_set_ctl(SEC_CTL_MOVE_EN);
    /* Register moved object [0x10000, 0x10100) owned by tid=2 */
    status = sec_sup_exec(SEC_CMD_MOVE_REGISTER, 0x10000ULL, 0x100ULL, 2ULL);
    if (status & (SEC_ST_CONFLICT_MOVE | SEC_ST_TABLE_FULL))
        return fail(1, "MOVE_REGISTER failed unexpectedly");

    /* Tid=1 checking overlapping range [0x10080, 0x10180) -> MUST CONFLICT */
    status = sec_sup_exec(SEC_CMD_MOVE_CHECK, 0x10080ULL, 0x100ULL, 1ULL);
    if (!(status & SEC_ST_CONFLICT_MOVE))
        return fail(1, "overlapping range for non-owner did not conflict");

    /* Tid=2 (owner!) checking same range [0x10000, 0x10100) -> MUST PASS */
    status = sec_sup_exec(SEC_CMD_MOVE_CHECK, 0x10000ULL, 0x100ULL, 2ULL);
    if (status & SEC_ST_CONFLICT_MOVE)
        return fail(1, "owner tid conflicted on its own moved object");

    /* Tid=1 checking adjacent non-overlapping range [0x10100, 0x10200) -> MUST PASS */
    status = sec_sup_exec(SEC_CMD_MOVE_CHECK, 0x10100ULL, 0x100ULL, 1ULL);
    if (status & SEC_ST_CONFLICT_MOVE)
        return fail(1, "non-overlapping adjacent range conflicted");

    /* Release moved object -> tid=1 now passes */
    sec_sup_exec(SEC_CMD_MOVE_RELEASE, 0x10000ULL, 0x100ULL, 0);
    status = sec_sup_exec(SEC_CMD_MOVE_CHECK, 0x10080ULL, 0x100ULL, 1ULL);
    if (status & SEC_ST_CONFLICT_MOVE)
        return fail(1, "released object still conflicted");

    sec_sup_get_stats(&st);
    if (st.move_conflict != 1 || st.move_ok < 4)
        return fail(1, "move_ok/move_conflict counters mismatch");
    kputs("PASS [Test 1]: Move Semantic overlap/owner/release verified (conflicts=");
    kputdec(st.move_conflict); kputs(", ok="); kputdec(st.move_ok); kputs(")\n");

    /* -----------------------------------------------------------------------
     * Test 2: Move Semantic + Spilled Segments (1.B: >8 segments in spill table)
     * ----------------------------------------------------------------------- */
    seg_sup_set_table((uint64_t)g_seg_spill_tbl, 32);
    seg_sup_set_ctl(SEG_CTL_TBL_EN); /* EN=0, TBL_EN=1 */
    seg_sup_clear_all();
    /* Pin slots 0 & 1, insert 10 more segments => 4 spilled to g_seg_spill_tbl! */
    seg_sup_set_slot(0, 0x80000000ULL, 0x100000ULL, SEG_PERM_RX | SEG_PERM_L);
    seg_sup_set_slot(1, 0x80100000ULL, 0x10000ULL,  SEG_PERM_RW | SEG_PERM_L);
    for (uint64_t i = 0; i < 10; i++) {
        if (seg_sup_insert(0x200000ULL + i * 0x1000ULL, 0x200ULL, SEG_PERM_RW) != 0)
            return fail(2, "seg_sup_insert failed");
    }
    if (seg_sup_get_tbl_len() != 4)
        return fail(2, "expected 4 spilled segments");

    /* First spilled entry is slot 2's evicted segment (0x200000, len 0x200).
     * Register Move on [0x200100, 0x200140) owned by tid=9. */
    sec_sup_exec(SEC_CMD_MOVE_CLEAR, 0, 0, 0);
    sec_sup_exec(SEC_CMD_MOVE_REGISTER, 0x200100ULL, 0x40ULL, 9ULL);

    /* Run CMD_SCHED_ADMIT for candidate tid=3 -> HW must scan live segs AND spilled table! */
    status = sec_sup_exec(SEC_CMD_SCHED_ADMIT, 3ULL, 0ULL, 0ULL);
    if (!(status & SEC_ST_CONFLICT_MOVE))
        return fail(2, "CMD_SCHED_ADMIT missed conflict in spilled segment table!");

    /* Candidate tid=9 (owner) -> must pass even with spilled table */
    status = sec_sup_exec(SEC_CMD_SCHED_ADMIT, 9ULL, 0ULL, 0ULL);
    if (status & SEC_ST_CONFLICT_MOVE)
        return fail(2, "CMD_SCHED_ADMIT falsely conflicted for owner tid");

    seg_sup_clear_all();
    sec_sup_exec(SEC_CMD_MOVE_CLEAR, 0, 0, 0);
    kputs("PASS [Test 2]: Spilled-segment Move intersection scan verified (4 spilled checked)\n");

    /* -----------------------------------------------------------------------
     * Test 3: LLC-Backed Coherent Move/Reentry Table (write-through + refill + cache hits)
     * ----------------------------------------------------------------------- */
    for (int i = 0; i < 512; i++) g_llc_sec_tbl[i] = 0;
    __asm__ __volatile__("fence rw, rw" ::: "memory");

    sec_sup_exec(SEC_CMD_RESET_STATS, 0, 0, 0);
    sec_sup_set_tbl_base((uint64_t)g_llc_sec_tbl);
    sec_sup_set_ctl(SEC_CTL_MOVE_EN | SEC_CTL_REENTRY_EN | SEC_CTL_TBL_EN);

    /* First command sees cache_dirty=1 -> refills from LLC (+1 refill), then writes through & bumps epoch! */
    status = sec_sup_exec(SEC_CMD_MOVE_REGISTER, 0x50000ULL, 0x80ULL, 7ULL);
    if (status & SEC_ST_CONFLICT_MOVE)
        return fail(3, "LLC MOVE_REGISTER conflicted");
    __asm__ __volatile__("fence rw, rw" ::: "memory");
    if (g_llc_sec_tbl[0] == 0)
        return fail(3, "LLC header epoch was not bumped on write-through");

    /* Next 5 checks must hit local MoveCache in 1 cycle (0 additional refills!) */
    for (int i = 0; i < 5; i++) {
        status = sec_sup_exec(SEC_CMD_MOVE_CHECK, 0x50010ULL, 0x20ULL, 4ULL);
        if (!(status & SEC_ST_CONFLICT_MOVE))
            return fail(3, "cached MoveCache check missed registered entry");
    }
    sec_sup_get_stats(&st);
    if (st.cache_refill != 1 || st.cache_hit != 5)
        return fail(3, "expected 1 LLC refill and 5 local MoveCache hits");

    /* Explicit CMD_CACHE_SYNC refills from LLC and preserves Move entry */
    sec_sup_exec(SEC_CMD_CACHE_SYNC, 0, 0, 0);
    status = sec_sup_exec(SEC_CMD_MOVE_CHECK, 0x50010ULL, 0x20ULL, 4ULL);
    if (!(status & SEC_ST_CONFLICT_MOVE))
        return fail(3, "entry lost after LLC CACHE_SYNC refill");
    sec_sup_get_stats(&st);
    if (st.cache_refill != 2 || st.cache_hit != 6)
        return fail(3, "expected 2 LLC refills after explicit sync");

    kputs("PASS [Test 3]: LLC MoveTable write-through & MoveCache refill verified (epoch=");
    kputdec(g_llc_sec_tbl[0]); kputs(", hits="); kputdec(st.cache_hit);
    kputs(", refills="); kputdec(st.cache_refill); kputs(")\n");

    /* -----------------------------------------------------------------------
     * Test 4: Reentry Control (preemption-safe occupied owner + temporal cooldown)
     * ----------------------------------------------------------------------- */
    sec_sup_exec(SEC_CMD_ENTRY_CLEAR, 0, 0, 0);
    sec_sup_set_cooldown(200ULL);
    /* Tid=10 enters entry 0xABCD */
    status = sec_sup_exec(SEC_CMD_ENTRY_ENTER, 0xABCDULL, 10ULL, 0ULL);
    if (status & SEC_ST_CONFLICT_REENTRY)
        return fail(4, "initial ENTRY_ENTER blocked");

    /* Tid=11 tries same entry while Tid=10 holds it (even if Tid=10 was preempted!) -> BLOCKED */
    status = sec_sup_exec(SEC_CMD_ENTRY_ENTER, 0xABCDULL, 11ULL, 0ULL);
    if (!(status & SEC_ST_CONFLICT_REENTRY))
        return fail(4, "concurrent reentry by tid=11 was not blocked");

    /* Tid=10 (same owner!) resuming entry 0xABCD -> ALLOWED */
    status = sec_sup_exec(SEC_CMD_ENTRY_ENTER, 0xABCDULL, 10ULL, 0ULL);
    if (status & SEC_ST_CONFLICT_REENTRY)
        return fail(4, "resuming owner tid=10 was falsely blocked");

    /* Tid=10 exits entry -> cooldown window (200 cycles) activates! */
    sec_sup_exec(SEC_CMD_ENTRY_EXIT, 0xABCDULL, 10ULL, 0ULL);
    status = sec_sup_exec(SEC_CMD_ENTRY_ENTER, 0xABCDULL, 11ULL, 0ULL);
    if (!(status & SEC_ST_CONFLICT_REENTRY))
        return fail(4, "reentry during cooldown window was not blocked");

    /* Wait >250 cycles for cooldown to expire */
    for (volatile int k = 0; k < 200; k++) { __asm__ __volatile__("nop"); }

    status = sec_sup_exec(SEC_CMD_ENTRY_ENTER, 0xABCDULL, 11ULL, 0ULL);
    if (status & SEC_ST_CONFLICT_REENTRY)
        return fail(4, "reentry after cooldown expiration was still blocked");
    sec_sup_exec(SEC_CMD_ENTRY_EXIT, 0xABCDULL, 11ULL, 0ULL);
    sec_sup_set_cooldown(0);
    kputs("PASS [Test 4]: Reentry control (occupied owner + cooldown window) verified\n");

    /* -----------------------------------------------------------------------
     * Test 5: Explicit `btb.flush` instruction (0x3400000b) in M-mode & U-mode
     * ----------------------------------------------------------------------- */
    sec_sup_exec(SEC_CMD_RESET_STATS, 0, 0, 0);
    sec_btb_flush();
    sec_btb_flush();

    g_expect_trap = 0;
    g_trap_count = 0;
    enter_priv_mode(0, u_btb_flush_fn, 6ULL, (uint64_t)_user_stack_top);
    if (g_trap_count != 0 || g_mode_ret != 12ULL)
        return fail(5, "U-mode btb.flush trapped or corrupted execution");
    sec_sup_get_stats(&st);
    if (st.btb_flush != 8ULL)
        return fail(5, "stat_btb_flush count mismatch (expected 2 M + 6 U = 8)");
    kputs("PASS [Test 5]: Explicit btb.flush instruction (M/U-mode) verified (flushes=");
    kputdec(st.btb_flush); kputs(")\n");

    /* -----------------------------------------------------------------------
     * Test 6: Non-Return Call Mitigation (U-mode infinite loop preempted!)
     * ----------------------------------------------------------------------- */
    sec_sup_set_ctl(SEC_CTL_NONRET_EN);
    sec_sup_exec(SEC_CMD_CLEAR_STATUS, 0, 0, 0);
    sec_sup_exec(SEC_CMD_XCALL_ENTER, 150ULL, 0, 0);
    g_expect_trap = 1;
    g_trap_count = 0;
    g_last_cause = 0;
    enter_priv_mode(0, u_infinite_loop_fn, 0, (uint64_t)_user_stack_top);
    status = sec_sup_get_status();
    sec_sup_get_stats(&st);
    if (g_trap_count != 1 || g_last_cause != 3 || !(status & SEC_ST_NONRET_EXPIRED) || st.nonret_preempt != 1)
        return fail(6, "non-return U-mode infinite loop was not preempted properly");
    kputs("PASS [Test 6]: Non-return U-mode infinite loop preempted (mcause=");
    kputdec(g_last_cause); kputs(", mepc="); kputhex(g_last_epc);
    kputs(", preempts="); kputdec(st.nonret_preempt); kputs(")\n");

    /* -----------------------------------------------------------------------
     * Test 7: Watchdog Privilege Hardening (U-mode cannot disarm XCALL!)
     * ----------------------------------------------------------------------- */
    sec_sup_set_ctl(SEC_CTL_NONRET_EN | SEC_CTL_USER_CFG);
    sec_sup_exec(SEC_CMD_CLEAR_STATUS, 0, 0, 0);
    sec_sup_exec(SEC_CMD_XCALL_ENTER, 200ULL, 0, 0);
    g_expect_trap = 1;
    g_trap_count = 0;
    g_last_cause = 0;
    enter_priv_mode(0, u_try_disarm_then_loop_fn, 0, (uint64_t)_user_stack_top);
    status = sec_sup_get_status();
    if (g_trap_count != 1 || g_last_cause != 3 || !(status & SEC_ST_NONRET_EXPIRED))
        return fail(7, "U-mode bypassed watchdog via CMD_XCALL_EXIT!");

    /* Also verify U-mode writing usec_xcall_budget (0x826) traps with IllegalInstruction (2) */
    g_expect_trap = 1;
    g_trap_count = 0;
    g_last_cause = 0;
    enter_priv_mode(0, u_try_write_budget_fn, 0, (uint64_t)_user_stack_top);
    if (g_trap_count != 1 || g_last_cause != 2)
        return fail(7, "U-mode write to usec_xcall_budget did not trap IllegalInstruction");
    kputs("PASS [Test 7]: Watchdog privilege hardening verified (U-mode disarm blocked)\n");

    /* -----------------------------------------------------------------------
     * Test 8: Cooperative Cross-Boundary Return (0 false preemptions)
     * ----------------------------------------------------------------------- */
    sec_sup_set_ctl(SEC_CTL_NONRET_EN);
    sec_sup_exec(SEC_CMD_CLEAR_STATUS, 0, 0, 0);
    sec_sup_get_stats(&st);
    uint64_t pre_preempts = st.nonret_preempt;

    sec_sup_exec(SEC_CMD_XCALL_ENTER, 5000ULL, 0, 0);
    g_expect_trap = 0;
    g_trap_count = 0;
    enter_priv_mode(0, u_cooperative_xcall_fn, 20ULL, (uint64_t)_user_stack_top);
    sec_sup_exec(SEC_CMD_XCALL_EXIT, 0, 0, 0);
    status = sec_sup_get_status();
    sec_sup_get_stats(&st);
    if (g_trap_count != 0 || g_mode_ret != 190ULL ||
        (status & SEC_ST_NONRET_EXPIRED) || st.nonret_preempt != pre_preempts)
        return fail(8, "cooperative cross-boundary return failed or falsely preempted");
    kputs("PASS [Test 8]: Cooperative cross-boundary return verified (0 false preemptions)\n");

    kputs("=== ALL 8/8 ATROPOSV2 TEMPORAL SECURITY SCHEDULING TESTS PASSED! ===\n");
    return 0;
}
