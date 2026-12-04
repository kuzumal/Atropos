/*
 * User-space example / benchmark demonstrating the fine-grained sub-page
 * segment isolation API (seg_iso.h) on LoomOS / Threadlet.
 *
 * Shows a short-lived worker accessing:
 *   - pinned shared read-only code segment (RX, L)
 *   - pinned private stack (RW, L)
 *   - private I/O request buffer (RW)
 *   - transfer object buffers (RW / RO)
 *   - optional overflow >8 buffers triggering transparent hardware spill to the
 *     protected kernel-allocated memory segment table!
 */

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "seg_iso.h"

extern char _start[];
extern char _etext[];

static uint8_t io_req_buf[256] __attribute__((aligned(64)));
static uint8_t xfer_bufs[10][64] __attribute__((aligned(64)));

int main(void) {
    uint64_t sp_now = 0;
    __asm__ __volatile__("mv %0, sp" : "=r"(sp_now));
    uint64_t stack_base = (sp_now & ~0xFFFULL) - 0x4000ULL;
    uint64_t stack_len  = 0x8000ULL;

    /* 1. Clear all hardware segment slots & spilled table entries */
    seg_sys_clear_all();

    /* 2. Pin code segment (slot 0) and private stack (slot 1) */
    uint64_t code_base = ((uint64_t)_start) & ~0xFFFULL;
    uint64_t code_len  = (((uint64_t)_etext - code_base) + 0xFFFULL) & ~0xFFFULL;
    seg_sys_set_slot(0, code_base, code_len, SEG_PERM_RX | SEG_PERM_L);
    seg_sys_set_slot(1, stack_base, stack_len, SEG_PERM_RW | SEG_PERM_L);

    /* 3. Insert private I/O buffer + 10 transfer buffers (12 total > 8 HW slots -> 4 spill) */
    seg_sys_insert((uint64_t)io_req_buf, sizeof(io_req_buf), SEG_PERM_RW);
    for (int i = 0; i < 10; i++) {
        if (seg_sys_insert((uint64_t)xfer_bufs[i], sizeof(xfer_bufs[i]), SEG_PERM_RW) != 0) {
            printf("seg_sys_insert failed at %d\n", i);
            return 1;
        }
    }

    /* 4. Enable U-mode sub-page segment enforcement + hardware spill table walk */
    seg_sys_set_enable(SEG_CTL_EN | SEG_CTL_TBL_EN);

    /* 5. Perform normal memory operations across all 10 buffers + I/O buffer */
    memset(io_req_buf, 0x5A, sizeof(io_req_buf));
    for (int i = 0; i < 10; i++) {
        xfer_bufs[i][0]  = (uint8_t)(0xA0 + i);
        xfer_bufs[i][63] = (uint8_t)(0xB0 + i);
    }

    /* 6. Disable enforcement before stdio/exit and print hardware stats */
    seg_sys_set_enable(0);

    struct seg_stats st;
    seg_sys_get_stats(&st);
    printf("[seg_user_demo] OK! hits=%llu misses=%llu refills=%llu spills=%llu faults=%llu tbl_len=%llu\n",
           (unsigned long long)st.hit,
           (unsigned long long)st.miss,
           (unsigned long long)st.refill,
           (unsigned long long)st.spill,
           (unsigned long long)st.fault,
           (unsigned long long)st.tbl_len);
    return 0;
}
