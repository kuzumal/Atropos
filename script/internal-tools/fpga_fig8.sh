#!/bin/sh

GUEST_AE_DIR="${GUEST_AE_DIR:-$(cd "$(dirname "$0")/.." && pwd)}"
THREADS_LIST=(2 4 8)

mkdir -p "${GUEST_AE_DIR}/result"

echo "threads,linux_sched,linux_cs,throughput" > "${GUEST_AE_DIR}/result/fig8.csv"

for i in "${THREADS_LIST[@]}"
do
  insmod "${GUEST_AE_DIR}/task_over/switch_${i}.ko"
  sleep 0.5
  rmmod switch.ko

  block=$(dmesg | grep -E "sched :|cs :|throughput:|break down" | tail -n 5)

  if [ -n "$block" ]; then
    parsed_values=$(echo "$block" | sed 's/^.*\]//' | sed 's/[^0-9\n]//g' | tr '\n' ' ')

    read -r sched cs throughput bd_sched bd_cs <<< "$parsed_values"

    echo "***Task_over Bench***: sched: ${sched}%, cs: ${cs}%, throughput: $throughput, bd_sched: $bd_sched, bd_cs: $bd_cs"
    echo "$sched, $cs, $throughput, $bd_sched, $bd_cs" > "${GUEST_AE_DIR}/result/switch_${i}"
    echo "$i,$sched,$cs,$throughput" >> "${GUEST_AE_DIR}/result/fig8.csv"
  else
    echo "Not found"
  fi

done

echo "" >> "${GUEST_AE_DIR}/result/fig8.csv"