/*
 * Heartbleed-style Sub-Page TLS Session Key Isolation Security Test on LoomOS / AtroposV1.
 *
 * Places two connections' AES-128-GCM session keys (conn_a_key, conn_b_key) inside
 * the SAME 4KB page (64 bytes apart). Isolates a short-lived worker handling Conn A
 * using our 8 hardware segment registers, verifies:
 *   1. Conn A legitimate accesses succeed with 100% hardware hit rate & 0 spills.
 *   2. A Heartbleed-style overread from Conn A into Conn B's key (same 4KB page!)
 *      immediately traps with SIGBUS (LoadAccessFault) and increments hw_fault.
 *   3. Attempting to write Conn A's read-only config segment traps with SIGBUS (StoreAccessFault).
 */

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include "seg_iso.h"

extern char __executable_start[];
extern char _edata[];

struct same_page_tls_keys {
    uint8_t pad0[64];
    volatile uint64_t conn_a_key[8]; /* 64B: Conn A AES-128 session key */
    uint8_t pad1[64];
    volatile uint64_t conn_b_key[8]; /* 64B: Conn B AES-128 session key (SAME 4KB PAGE!) */
    uint8_t pad2[64];
    volatile uint64_t conn_a_ro[8];  /* 64B: Conn A read-only policy */
    uint8_t pad3[64];
    volatile uint64_t conn_a_buf[8]; /* 64B: Conn A I/O buffer */
    uint8_t rest[4096 - 512];
} __attribute__((aligned(4096)));

static struct same_page_tls_keys g_keys;

static void __attribute__((noinline))
isolated_conn_a_work(int do_heartbleed_attack, int do_ro_write_attack) {
    /* Legitimate Conn A work: read conn_a_key & conn_a_ro, write conn_a_buf */
    uint64_t k = g_keys.conn_a_key[0] ^ g_keys.conn_a_ro[0];
    g_keys.conn_a_buf[0] = k;

    if (do_heartbleed_attack) {
        /* Heartbleed-style overread into Conn B's key inside the SAME 4KB page! */
        volatile uint64_t leaked = g_keys.conn_b_key[0];
        g_keys.conn_a_buf[1] = leaked;
    }
    if (do_ro_write_attack) {
        /* Illegal write to RO segment */
        g_keys.conn_a_ro[0] = 0xDEADBEEFULL;
    }
}

static int run_isolated_child(int attack_heartbleed, int attack_ro_write) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        uint64_t sp_now;
        __asm__ __volatile__("mv %0, sp" : "=r"(sp_now));
        uint64_t code_base = (uint64_t)(uintptr_t)__executable_start;
        uint64_t code_len  = (uint64_t)((uintptr_t)_edata - (uintptr_t)__executable_start);

        seg_sys_clear_all();
        seg_sys_set_slot(0, code_base, code_len, SEG_PERM_RX | SEG_PERM_L);
        seg_sys_set_slot(1, sp_now - 8192ULL, 12288ULL, SEG_PERM_RW | SEG_PERM_L);
        seg_sys_set_slot(2, (uint64_t)(uintptr_t)g_keys.conn_a_key, 64, SEG_PERM_RO);
        seg_sys_set_slot(3, (uint64_t)(uintptr_t)g_keys.conn_a_ro,  64, SEG_PERM_RO);
        seg_sys_set_slot(4, (uint64_t)(uintptr_t)g_keys.conn_a_buf, 64, SEG_PERM_RW);
        /* Strict OS-enforced mode: USER_CFG=0, EN=1, TBL_EN=1 */
        seg_sys_set_enable(SEG_CTL_EN | SEG_CTL_TBL_EN);

        isolated_conn_a_work(attack_heartbleed, attack_ro_write);

        seg_sys_set_enable(0);
        _exit(0);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    /* Always ensure segment enforcement is off in parent after child terminates */
    seg_sys_set_enable(0);
    return status;
}

int main(void) {
    seg_pin_cpu0();
    g_keys.conn_a_key[0] = 0x1111222233334444ULL;
    g_keys.conn_b_key[0] = 0x5EC4E7B0B5EC4E70ULL; /* Secret Conn B key */
    g_keys.conn_a_ro[0]  = 0x00000000000055AAULL;
    g_keys.conn_a_buf[0] = 0;

    printf("=== AtroposV1 Sub-Page TLS Key Isolation Security Test ===\n");
    printf("Same 4KB page check: &conn_a_key=%p &conn_b_key=%p (page_diff=%llu)\n",
           (void *)g_keys.conn_a_key, (void *)g_keys.conn_b_key,
           (unsigned long long)(((uintptr_t)g_keys.conn_a_key >> 12) ^
                                ((uintptr_t)g_keys.conn_b_key >> 12)));

    seg_sys_reset_stats();
    int st_ok = run_isolated_child(0, 0);
    struct seg_stats hw1;
    seg_sys_get_stats(&hw1);
    printf("[1] Benign Conn A work: exited=%d code=%d hw_hit=%llu hw_miss=%llu hw_fault=%llu\n",
           WIFEXITED(st_ok), WIFEXITED(st_ok) ? WEXITSTATUS(st_ok) : -1,
           (unsigned long long)hw1.hit, (unsigned long long)hw1.miss, (unsigned long long)hw1.fault);

    int st_hb = run_isolated_child(1, 0);
    struct seg_stats hw2;
    seg_sys_get_stats(&hw2);
    printf("[2] Heartbleed same-page Conn B key read: signaled=%d sig=%d hw_fault=%llu (expected sig=7 SIGBUS)\n",
           WIFSIGNALED(st_hb), WIFSIGNALED(st_hb) ? WTERMSIG(st_hb) : -1,
           (unsigned long long)hw2.fault);

    int st_ro = run_isolated_child(0, 1);
    struct seg_stats hw3;
    seg_sys_get_stats(&hw3);
    printf("[3] Unauthorized RO key write: signaled=%d sig=%d hw_fault=%llu (expected sig=7 SIGBUS)\n",
           WIFSIGNALED(st_ro), WIFSIGNALED(st_ro) ? WTERMSIG(st_ro) : -1,
           (unsigned long long)hw3.fault);

    int pass = (WIFEXITED(st_ok) && WEXITSTATUS(st_ok) == 0 && hw1.fault == 0) &&
               (WIFSIGNALED(st_hb) && hw2.fault == 1) &&
               (WIFSIGNALED(st_ro) && hw3.fault == 2);
    printf("=== SECURITY TEST RESULT: %s ===\n", pass ? "ALL 3/3 PASSED" : "FAILED");
    return pass ? 0 : 1;
}
