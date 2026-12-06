#include <stdio.h>
#include <string.h>
#include "mmp.h"

int main(int argc, char **argv) {
    mmp_pin_cpu0();
    if (argc > 1 && strcmp(argv[1], "reset") == 0) {
        mmp_reset_stats();
        printf("mmp_stats_reset=1\n");
        return 0;
    }
    mmp_stats_t st;
    if (mmp_get_stats(&st) != 0) {
        mmp_read_stats_fast(&st);
    }
    uint64_t tot = st.hit + st.miss;
    double hr = tot ? (100.0 * (double)st.hit / (double)tot) : 100.0;
    double wpm = st.miss ? ((double)st.walk_loads / (double)st.miss) : 0.0;
    printf("hw_hit=%llu hw_miss=%llu hit_rate=%.4f%% walk_loads=%llu walk_per_miss=%.2f "
           "dom_switch=%llu plb_flush=%llu hw_fault=%llu ctl=0x%llx pdid=%llu pmtb=0x%llx\n",
           (unsigned long long)st.hit,
           (unsigned long long)st.miss,
           hr,
           (unsigned long long)st.walk_loads,
           wpm,
           (unsigned long long)st.dom_switch,
           (unsigned long long)st.plb_flush,
           (unsigned long long)st.fault,
           (unsigned long long)st.ctl,
           (unsigned long long)st.pdid,
           (unsigned long long)st.pmtb);
    return 0;
}
