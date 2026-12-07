#include <stdio.h>
#include <string.h>
#include "seg_iso.h"

int main(int argc, char **argv) {
    seg_pin_cpu0();
    if (argc > 1 && strcmp(argv[1], "reset") == 0) {
        seg_sys_reset_stats();
        printf("[seg_stat] reset ok\n");
        return 0;
    }
    struct seg_stats st;
    if (seg_sys_get_stats(&st) != 0) {
        printf("[seg_stat] SYS_SEG_CTL failed\n");
        return 1;
    }
    uint64_t total = st.hit + st.miss;
    uint64_t hit_x10000 = total ? (st.hit * 10000ULL) / total : 10000ULL;
    long ctx_sw = seg_syscall(7ULL, 0, 0, 0, 0);
    printf("hw_hit=%llu hw_miss=%llu hit_rate=%llu.%02llu%% hw_refill=%llu hw_spill=%llu hw_fault=%llu tbl_len=%llu ctl=0x%llx seg_ctx_switches=%ld\n",
           (unsigned long long)st.hit,
           (unsigned long long)st.miss,
           (unsigned long long)(hit_x10000 / 100ULL),
           (unsigned long long)(hit_x10000 % 100ULL),
           (unsigned long long)st.refill,
           (unsigned long long)st.spill,
           (unsigned long long)st.fault,
           (unsigned long long)st.tbl_len,
           (unsigned long long)st.ctl,
           ctx_sw);
    return 0;
}
