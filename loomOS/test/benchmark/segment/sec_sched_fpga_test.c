/*
 * Live AtroposV2 FPGA Hardware Verification Suite on LoomOS.
 *
 * Tests all 4 temporal security scheduling policies on live VCU118 FPGA silicon:
 *   [1] Policy 1 (Move Semantic): LLC-backed MoveTable + MoveCache overlap/owner/release
 *   [2] Policy 2 (Reentry Control): occupied (entry_id, owner_tid) across preemptions + cooldown
 *   [3] Policy 3 (Spectre Mitigation): explicit `btb.flush` (0x3400000b) in U-mode + stat_btb_flush
 *   [4] Policy 4 (Non-Return Call Mitigation): forked U-mode infinite loop preempted by HW watchdog
 *   [5] Policy 4 Hardening: U-mode with USER_CFG=1 cannot disarm XCALL_EXIT (still preempted!)
 */

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/wait.h>
#include "sec_sched.h"

static int run_nonret_child(int try_disarm) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        /* Arm S-mode watchdog with 50,000-cycle budget (~2ms on 25MHz FPGA) */
        sec_sys_set_ctl(SEC_CTL_NONRET_EN | (try_disarm ? SEC_CTL_USER_CFG : 0ULL));
        sec_sys_exec(SEC_CMD_CLEAR_STATUS, 0, 0, 0);
        sec_sys_xcall_arm(50000ULL, 0, 0, 0);

        if (try_disarm) {
            /* Untrusted callee attempts to disarm watchdog -> MUST be ignored by HW! */
            (void)sec_user_exec(SEC_CMD_XCALL_EXIT, 0, 0, 0);
        }
        /* Non-returning infinite loop */
        volatile uint64_t spin = 0;
        for (;;) {
            spin++;
        }
        _exit(0);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    sec_sys_xcall_disarm(0, 0);
    return status;
}

int main(void) {
    seg_pin_cpu0();
    printf("=== AtroposV2 Live FPGA Temporal Security Scheduling Verification ===\n");

    sec_sys_set_ctl(0);
    sec_sys_exec(SEC_CMD_MOVE_CLEAR, 0, 0, 0);
    sec_sys_exec(SEC_CMD_ENTRY_CLEAR, 0, 0, 0);
    sec_sys_exec(SEC_CMD_CLEAR_STATUS, 0, 0, 0);
    sec_sys_reset_stats();

    /* [1] Policy 1: Move Semantic + LLC coherent MoveCache */
    sec_sys_set_ctl(SEC_CTL_MOVE_EN | SEC_CTL_REENTRY_EN | SEC_CTL_TBL_EN | SEC_CTL_USER_CFG);
    long st1 = sec_sys_exec(SEC_CMD_MOVE_REGISTER, 0x40000ULL, 0x200ULL, 2ULL);
    long st2 = sec_user_exec(SEC_CMD_MOVE_CHECK, 0x40080ULL, 0x40ULL, 1ULL); /* conflict */
    long st3 = sec_user_exec(SEC_CMD_MOVE_CHECK, 0x40080ULL, 0x40ULL, 2ULL); /* owner ok */
    sec_sys_exec(SEC_CMD_MOVE_RELEASE, 0x40000ULL, 0x200ULL, 0ULL);
    long st4 = sec_user_exec(SEC_CMD_MOVE_CHECK, 0x40080ULL, 0x40ULL, 1ULL); /* released ok */
    int p1 = !(st1 & SEC_ST_CONFLICT_MOVE) && (st2 & SEC_ST_CONFLICT_MOVE) &&
             !(st3 & SEC_ST_CONFLICT_MOVE) && !(st4 & SEC_ST_CONFLICT_MOVE);
    printf("[1] Policy 1 (Move Semantic + LLC MoveCache): %s (st2=0x%lx st3=0x%lx st4=0x%lx)\n",
           p1 ? "PASS" : "FAIL", st2, st3, st4);

    /* [2] Policy 2: Reentry Control (occupied owner + cooldown) */
    sec_sys_set_cooldown(500ULL);
    long r1 = sec_user_exec(SEC_CMD_ENTRY_ENTER, 0xBEEFULL, 10ULL, 0ULL); /* ok */
    long r2 = sec_user_exec(SEC_CMD_ENTRY_ENTER, 0xBEEFULL, 11ULL, 0ULL); /* blocked */
    long r3 = sec_user_exec(SEC_CMD_ENTRY_ENTER, 0xBEEFULL, 10ULL, 0ULL); /* resume owner ok */
    sec_user_exec(SEC_CMD_ENTRY_EXIT, 0xBEEFULL, 10ULL, 0ULL);
    long r4 = sec_user_exec(SEC_CMD_ENTRY_ENTER, 0xBEEFULL, 11ULL, 0ULL); /* cooldown blocked */
    for (volatile int k = 0; k < 400; k++) { __asm__ __volatile__("nop"); }
    long r5 = sec_user_exec(SEC_CMD_ENTRY_ENTER, 0xBEEFULL, 11ULL, 0ULL); /* post-cooldown ok */
    sec_user_exec(SEC_CMD_ENTRY_EXIT, 0xBEEFULL, 11ULL, 0ULL);
    sec_sys_set_cooldown(0ULL);
    int p2 = !(r1 & SEC_ST_CONFLICT_REENTRY) && (r2 & SEC_ST_CONFLICT_REENTRY) &&
             !(r3 & SEC_ST_CONFLICT_REENTRY) && (r4 & SEC_ST_CONFLICT_REENTRY) &&
             !(r5 & SEC_ST_CONFLICT_REENTRY);
    printf("[2] Policy 2 (Reentry Control + cooldown): %s\n", p2 ? "PASS" : "FAIL");

    /* [3] Policy 3: Explicit btb.flush instruction in U-mode */
    struct sec_sched_stats_ext b0, b1;
    sec_sys_get_stats(&b0);
    for (int i = 0; i < 8; i++) sec_btb_flush();
    sec_sys_get_stats(&b1);
    int p3 = (b1.btb_flush - b0.btb_flush) == 8ULL;
    printf("[3] Policy 3 (U-mode btb.flush 0x3400000b): %s (delta_flushes=%llu)\n",
           p3 ? "PASS" : "FAIL", (unsigned long long)(b1.btb_flush - b0.btb_flush));

    /* [4] Policy 4: Non-return infinite loop preempted by HW watchdog */
    int wst1 = run_nonret_child(0);
    struct sec_sched_stats_ext s4;
    sec_sys_get_stats(&s4);
    int p4 = WIFSIGNALED(wst1) && (s4.nonret_preempt == 1ULL);
    printf("[4] Policy 4 (Non-return infinite loop preempt): %s (signaled=%d sig=%d preempts=%llu)\n",
           p4 ? "PASS" : "FAIL", WIFSIGNALED(wst1), WIFSIGNALED(wst1) ? WTERMSIG(wst1) : -1,
           (unsigned long long)s4.nonret_preempt);

    /* [5] Policy 4 Hardening: U-mode disarm attempt ignored, still preempted */
    int wst2 = run_nonret_child(1);
    struct sec_sched_stats_ext s5;
    sec_sys_get_stats(&s5);
    int p5 = WIFSIGNALED(wst2) && (s5.nonret_preempt == 2ULL);
    printf("[5] Policy 4 Hardening (U-mode disarm blocked): %s (signaled=%d sig=%d preempts=%llu)\n",
           p5 ? "PASS" : "FAIL", WIFSIGNALED(wst2), WIFSIGNALED(wst2) ? WTERMSIG(wst2) : -1,
           (unsigned long long)s5.nonret_preempt);

    printf("[counters] move_ok=%llu move_conflict=%llu reentry_ok=%llu reentry_block=%llu "
           "btb_flush=%llu nonret_preempt=%llu cache_hit=%llu cache_refill=%llu\n",
           (unsigned long long)s5.move_ok, (unsigned long long)s5.move_conflict,
           (unsigned long long)s5.reentry_ok, (unsigned long long)s5.reentry_block,
           (unsigned long long)s5.btb_flush, (unsigned long long)s5.nonret_preempt,
           (unsigned long long)s5.cache_hit, (unsigned long long)s5.cache_refill);

    int all_ok = p1 && p2 && p3 && p4 && p5;
    printf("=== ATROPOSV2 FPGA SECURITY RESULT: %s ===\n", all_ok ? "ALL 5/5 PASSED" : "FAILED");
    return all_ok ? 0 : 1;
}
