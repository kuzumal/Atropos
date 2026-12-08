#!/usr/bin/env python3
"""
Run Worker Thread Creation Breakdown & Pre-Warming Pool (POOL=0/1/2 x Mode 1/2)
on a live persistent AtroposV2 LoomOS FPGA session via script/fpga_session.py.
"""

import subprocess
import sys
from pathlib import Path

EXP_DIR = Path(__file__).resolve().parent
BIN_POOLED = EXP_DIR / "bin" / "nginx_mt_pooled.strip"
BIN_MICRO = EXP_DIR / "bin" / "spawn_micro"
FPGA_SESS = "/home/qxh/Atropos/script/fpga_session.py"


def gcmd(c, timeout=45):
    r = subprocess.run(
        ["python3", FPGA_SESS, "cmd", c, "--timeout", str(timeout)],
        text=True,
        capture_output=True,
    )
    return r.returncode, r.stdout, r.stderr


def main():
    assert BIN_POOLED.exists() and BIN_MICRO.exists(), "Run build_mt_experiments.sh first!"
    subprocess.run(["python3", FPGA_SESS, "push", str(BIN_MICRO), "/tmp/spawn_micro", "--timeout", "60"], check=True)
    subprocess.run(["python3", FPGA_SESS, "push", str(BIN_POOLED), "/tmp/nginx_mt_pooled", "--timeout", "90"], check=True)

    print("=== LoomOS Micro-Cost Breakdown ===")
    _, out, _ = gcmd("/tmp/spawn_micro", timeout=30)
    print(out.strip())

    gcmd("echo 1 > /tmp/erim_mt_exit_spawn && echo 0 > /tmp/erim_mt_sectest")
    for pool in (0, 1, 2):
        for mode in (1, 2):
            for run in (1, 2):
                gcmd(f"echo {mode} > /tmp/erim_mt_mode && echo {pool} > /tmp/erim_mt_pool")
                rc, out, _ = gcmd("/tmp/nginx_mt_pooled -c /usr/local/nginx/conf/nginx_mt.conf", timeout=30)
                print(f"=== POOL={pool} MODE={mode} RUN={run} (rc={rc}) ===")
                print(out.strip())
    gcmd("echo 0 > /tmp/erim_mt_exit_spawn")


if __name__ == "__main__":
    main()
