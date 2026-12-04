#include <stdio.h>
#include <string.h>
#include "sec_sched.h"

int main(int argc, char **argv) {
    seg_pin_cpu0();
    if (argc > 1 && strcmp(argv[1], "reset") == 0) {
        seg_sys_reset_stats();
        sec_sys_reset_stats();
        printf("[sec_stat] reset ok\n");
        return 0;
    }
    struct seg_stats seg;
    struct sec_sched_stats_ext sec;
    if (seg_sys_get_stats(&seg) != 0 || sec_sys_get_stats(&sec) != 0) {
        printf("[sec_stat] syscall failed\n");
        return 1;
    }
    uint64_t tot = seg.hit + seg.miss;
    uint64_t hr = tot ? (seg.hit * 10000ULL) / tot : 10000ULL;
    printf("hw_hit=%llu hw_miss=%llu hit_rate=%llu.%02llu%% hw_refill=%llu hw_spill=%llu hw_fault=%llu "
           "move_ok=%llu move_conflict=%llu reentry_ok=%llu reentry_block=%llu "
           "btb_flush=%llu nonret_preempt=%llu cache_hit=%llu cache_refill=%llu\n",
           (unsigned long long)seg.hit,
           (unsigned long long)seg.miss,
           (unsigned long long)(hr / 100ULL),
           (unsigned long long)(hr % 100ULL),
           (unsigned long long)seg.refill,
           (unsigned long long)seg.spill,
           (unsigned long long)seg.fault,
           (unsigned long long)sec.move_ok,
           (unsigned long long)sec.move_conflict,
           (unsigned long long)sec.reentry_ok,
           (unsigned long long)sec.reentry_block,
           (unsigned long long)sec.btb_flush,
           (unsigned long long)sec.nonret_preempt,
           (unsigned long long)sec.cache_hit,
           (unsigned long long)sec.cache_refill);
    return 0;
}
