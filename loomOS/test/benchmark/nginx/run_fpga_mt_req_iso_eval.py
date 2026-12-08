#!/usr/bin/env python3
"""
Unified Live VCU118 FPGA Evaluation Runner for Multi-Worker-Thread Per-User-Request Isolation:
  --suite v2  : AtroposV2 bitstream (Mode 0 Baseline, Mode 1 Seg+SecSched Batched, Mode 2 Unbatched)
  --suite mpk : AtroposMPK bitstream (Mode 0 Baseline, Mode 3 MPK-Static, Mode 4 MPK-Dynamic)
  --suite mmp : AstroposMMP bitstream (Mode 0 Baseline, Mode 5 MMP-Reuse, Mode 6 MMP-Fresh)

Uses script/fpga_session.py so the FPGA bitstream is flashed at most ONCE per suite and
nginx_mt_iso.strip is pushed directly over tap0 via download_from_host.sh.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

NGX_ROOT = Path(__file__).resolve().parent
NGINX_BIN = NGX_ROOT / "mt_experiments" / "bin" / "nginx_mt_iso.strip"
OUT_JSON = NGX_ROOT / "fpga_mt_req_iso_results.json"
FPGA_SESS = "/home/qxh/Atropos/script/fpga_session.py"

BITSTREAMS = {
    "v2":  "/home/qxh/Atropos/chipyard/sims/firesim/deploy/results-build/2026-12-04--13-32-54-AtroposV2/cl_xilinx_vcu118-firesim-FireSim-FireSimAtroposV2Config-BaseXilinxVCU118Config/xilinx_vcu118/firesim.bit",
    "mpk": "/home/qxh/Atropos/chipyard/sims/firesim/deploy/results-build/2026-12-05--11-07-41-AtroposMPK/cl_xilinx_vcu118-firesim-FireSim-FireSimAtroposMPKConfig-BaseXilinxVCU118Config/xilinx_vcu118/firesim.bit",
    "mmp": "/home/qxh/Atropos/chipyard/sims/firesim/deploy/results-build/2026-12-05--20-21-35-AstroposMMP/cl_xilinx_vcu118-firesim-FireSim-FireSimAstroposMMPConfig-BaseXilinxVCU118Config/xilinx_vcu118/firesim.bit",
}

SUITES = {
    "v2": {
        "sectest_mode": 1,
        "modes": [
            (0, "Baseline (3 MT Workers, No Isolation) [V2]"),
            (1, "Atropos (Seg + SecSched Batched)"),
            (2, "Atropos (Seg + SecSched Unbatched)"),
        ],
    },
    "mpk": {
        "sectest_mode": 4,
        "modes": [
            (0, "Baseline (3 MT Workers, No Isolation) [MPK]"),
            (3, "MPK-Static (Cross-Worker pkey + wrpkru-only)"),
            (4, "MPK-Dynamic (Per-Request pkey_mprotect + wrpkru)"),
        ],
    },
    "mmp": {
        "sectest_mode": 5,
        "modes": [
            (0, "Baseline (3 MT Workers, No Isolation) [MMP]"),
            (5, "MMP-Reuse (Per-Worker Reusable Req PD + 4B Update)"),
            (6, "MMP-Fresh (Fresh Per-Request PD + Cold PLB)"),
        ],
    },
}

SIZES = [0, 1, 4, 16, 64, 128]
AB_CONC = 6
AB_REQS = 30


def sh(cmd, timeout=180):
    env = os.environ.copy()
    for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"):
        env.pop(k, None)
    return subprocess.run(cmd, shell=True, text=True, capture_output=True, timeout=timeout, env=env)


def gcmd(command, timeout=60):
    r = subprocess.run(
        ["python3", FPGA_SESS, "cmd", command, "--timeout", str(timeout)],
        text=True, capture_output=True,
    )
    return r.returncode, r.stdout, r.stderr


def parse_kv(txt):
    d = {}
    for m in re.finditer(r"(\w+)=([^\s]+)", txt):
        k, v = m.group(1), m.group(2)
        try:
            d[k] = int(v)
        except ValueError:
            try:
                d[k] = float(v)
            except ValueError:
                d[k] = v
    return d


def parse_ab(txt):
    def gf(pat):
        m = re.search(pat, txt)
        return float(m.group(1)) if m else None

    def gi(pat):
        m = re.search(pat, txt)
        return int(m.group(1)) if m else None

    return {
        "complete": gi(r"Complete requests:\s+(\d+)"),
        "failed": gi(r"Failed requests:\s+(\d+)"),
        "non2xx": gi(r"Non-2xx responses:\s+(\d+)") or 0,
        "rps": gf(r"Requests per second:\s+([0-9.]+)"),
        "mean_ms": gf(r"Time per request:\s+([0-9.]+)\s+\[ms\]\s+\(mean\)"),
        "transfer_kbps": gf(r"Transfer rate:\s+([0-9.]+)"),
        "time_taken_s": gf(r"Time taken for tests:\s+([0-9.]+)"),
    }


def kill_nginx():
    gcmd("if [ -f /tmp/nginx.pid ]; then busybox kill -9 $(busybox cat /tmp/nginx.pid); fi || true")
    gcmd("busybox killall -9 nginx_mt_iso || true")
    gcmd("busybox rm -f /tmp/nginx.pid /tmp/nginx_mt_req_stats.txt /tmp/nginx_mt_sectest.txt /tmp/nginx_stdout.log /tmp/nginx_error.log")
    time.sleep(0.4)


def run_suite(suite_name, no_flash=False):
    cfg = SUITES[suite_name]
    bit = BITSTREAMS[suite_name]
    assert Path(bit).exists(), f"Missing bitstream {bit}"
    assert NGINX_BIN.exists(), f"Missing {NGINX_BIN}"

    print(f"\n================ SUITE: {suite_name.upper()} ================", flush=True)
    subprocess.run(["python3", FPGA_SESS, "stop"], check=False)
    start_cmd = ["python3", FPGA_SESS, "start"]
    if no_flash:
        start_cmd.append("--no-flash")
    else:
        start_cmd += ["--bitstream", bit]
    r_st = subprocess.run(start_cmd, text=True)
    if r_st.returncode != 0:
        raise RuntimeError(f"Failed to start FPGA session for {suite_name}")

    print(f"[{suite_name}] Pushing {NGINX_BIN.name} -> /tmp/nginx_mt_iso ...", flush=True)
    r_push = subprocess.run(
        ["python3", FPGA_SESS, "push", str(NGINX_BIN), "/tmp/nginx_mt_iso", "--timeout", "120"],
        text=True,
    )
    if r_push.returncode != 0:
        raise RuntimeError("Push failed!")

    data = {}
    if OUT_JSON.exists():
        data = json.loads(OUT_JSON.read_text())
    suite_res = {"bitstream": bit, "sectest": {}, "modes": {}}

    # 1. Live Cross-Worker + Per-Request Hardware Security Self-Test
    sm = cfg["sectest_mode"]
    kill_nginx()
    gcmd(f"echo {sm} > /tmp/erim_req_iso_mode && echo 1 > /tmp/erim_mt_sectest")
    rc, sec_out, _ = gcmd("/tmp/nginx_mt_iso -p /usr/local/nginx -c /usr/local/nginx/conf/nginx_mt.conf", timeout=45)
    _, sec_file, _ = gcmd("if [ -f /tmp/nginx_mt_sectest.txt ]; then busybox cat /tmp/nginx_mt_sectest.txt; fi")
    full_sec = (sec_out + "\n" + sec_file).strip()
    print(f"[{suite_name}] SECTEST (rc={rc}):\n{full_sec}", flush=True)
    passed = ("RESULT: 4/4" in full_sec)
    suite_res["sectest"] = {"passed": passed, "rc": rc, "output": full_sec}
    if not passed:
        print(f"[WARNING] SECTEST did not pass 4/4 for {suite_name}!", flush=True)

    # 2. Multi-Worker-Thread Per-User-Request Performance Benchmark
    for mode, label in cfg["modes"]:
        print(f"\n--- [{suite_name}] Mode {mode}: {label} ---", flush=True)
        kill_nginx()
        gcmd(f"echo {mode} > /tmp/erim_req_iso_mode && echo 0 > /tmp/erim_mt_sectest")
        gcmd("/tmp/nginx_mt_iso -p /usr/local/nginx -c /usr/local/nginx/conf/nginx_mt.conf >/tmp/nginx_stdout.log 2>&1 &")
        time.sleep(2.0)

        warm_ok = False
        for _ in range(12):
            c = sh("curl -sk --max-time 8 https://172.16.0.2:8443/0kb.bin -o /dev/null -w '%{http_code}'", timeout=15)
            if c.returncode == 0 and c.stdout.strip() == "200":
                warm_ok = True
                break
            time.sleep(0.8)
        if not warm_ok:
            _, log_txt, _ = gcmd("busybox cat /tmp/nginx_stdout.log; busybox cat /tmp/nginx_error.log; busybox cat /tmp/nginx_mt_req_stats.txt")
            print(f"[ERROR] Mode {mode} warmup failed!\n{log_txt}", flush=True)
            suite_res["modes"][str(mode)] = {"label": label, "error": "warmup_failed", "logs": log_txt}
            continue

        mode_res = {"label": label, "sizes": {}, "final_stats": {}}
        for sz in SIZES:
            url = f"https://172.16.0.2:8443/{sz}kb.bin"
            ab_cmd = f"ab -k -c {AB_CONC} -n {AB_REQS} -f TLS1.2 -Z ECDHE-RSA-AES128-GCM-SHA256 {url}"
            ab_p = sh(ab_cmd, timeout=180)
            ab_m = parse_ab(ab_p.stdout)
            _, st_txt, _ = gcmd("busybox cat /tmp/nginx_mt_req_stats.txt")
            st_kv = parse_kv(st_txt)
            mode_res["sizes"][str(sz)] = {"ab": ab_m, "cum_stats": st_kv}
            print(
                f"  {sz:3d}KB: complete={ab_m['complete']}/{AB_REQS} fail={ab_m['failed']} "
                f"rps={ab_m['rps']} mean_ms={ab_m['mean_ms']} kb/s={ab_m['transfer_kbps']} "
                f"| calls={st_kv.get('iso_calls',0)} setup={st_kv.get('avg_setup',0)} "
                f"sched={st_kv.get('avg_sched',0)} cipher={st_kv.get('avg_cipher',0)} td={st_kv.get('avg_td',0)}",
                flush=True,
            )

        _, final_txt, _ = gcmd("busybox cat /tmp/nginx_mt_req_stats.txt")
        mode_res["final_stats"] = parse_kv(final_txt)
        print(f"  [final stats] {final_txt.strip()}", flush=True)
        suite_res["modes"][str(mode)] = mode_res

    kill_nginx()
    data[suite_name] = suite_res
    OUT_JSON.write_text(json.dumps(data, indent=2))
    print(f"[{suite_name}] Saved results to {OUT_JSON}", flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--suite", choices=["v2", "mpk", "mmp"], required=True)
    ap.add_argument("--no-flash", action="store_true")
    args = ap.parse_args()
    run_suite(args.suite, no_flash=args.no_flash)


if __name__ == "__main__":
    main()
