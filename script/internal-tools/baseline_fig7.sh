#!/usr/bin/env bash

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../env.sh"

export FPGA_IMG="${FIRESIM_RUNS_DIR}/sim_slot_0/br-base0-br-base.img"
export MOUNT_POINT="${FIRESIM_RUNS_DIR}/mnt"

# wait for booting the Linux
sleep 600

# Log in
screen -S fsim0 -X stuff "root\n"

sleep 5

# Running the benchmark on fpga-linux
screen -S fsim0 -X stuff "GUEST_AE_DIR=${GUEST_AE_DIR} ${GUEST_AE_DIR}/tool/fpga_fig7.sh\n"

# Waiting for the experiment
sleep 60

# Get the result in fpga
screen -S fsim0 -X stuff "GUEST_AE_DIR=${GUEST_AE_DIR} ${GUEST_AE_DIR}/tool/fpga_fig7_bottom_half.sh\n"
sleep 5

# get the screenshot and parse the result
screen -S fsim0 -X stuff "cat ${GUEST_AE_DIR}/result/fig7.csv\n"
sleep 5
screen -S fsim0 -X hardcopy "/tmp/threadlet-ae-fig7"
tac /tmp/threadlet-ae-fig7 | awk '
  $0 ~ /metric,time/ {
    if (state == 1) {
      print "metric,time"
      exit
    }
  }
  state == 0 && match($0, /d_t_notification,[0-9a-zA-Z_.-]+/) {
    print substr($0, RSTART, RLENGTH)
    state = 1
    next
  }
  state == 1 {
    if (match($0, /[0-9a-zA-Z_.-]+,[0-9a-zA-Z_.-]+/)) {
      print substr($0, RSTART, RLENGTH)
    }
  }
' | tac > $AE_HOME/result/fig7/baseline.csv

# shut down fpga
"${SCRIPT_DIR}/kill_fpga.sh"