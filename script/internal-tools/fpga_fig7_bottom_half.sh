#!/bin/sh

GUEST_AE_DIR="${GUEST_AE_DIR:-$(cd "$(dirname "$0")/.." && pwd)}"

# Bottom half
rmmod ipi.ko
t_t=$(dmesg | tail -n 1 | awk '{for(i=1;i<=NF;i++) if($i=="tsc") print $(i-1)}')
echo "t_t_notification,$t_t" >> "${GUEST_AE_DIR}/result/fig7.csv"
echo "d_t_notification,1032" >> "${GUEST_AE_DIR}/result/fig7.csv"
echo "" >> "${GUEST_AE_DIR}/result/fig7.csv"