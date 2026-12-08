#!/usr/bin/env python3
"""
Live VCU118 Nginx MMP PD-ID Consumption & Wrap-Around Overhead Runner.
Live-updates /tmp/nginx_mmp_pd_churn via download_from_host.sh (fpga_session.py push)
without rebooting LoomOS or re-flashing the FPGA.
"""

import json
import os
import re
import subprocess
import time
from pathlib import Path

EXP_DIR = Path(__file__).resolve().parent
BIN_PATH = EXP_DIR / "bin" / "nginx_mmp_pd_churn.strip"
OUT_JSON = EXP_DIR / "fpga_mmp_pd_churn_results.json"
FPGA_SESS = "/home/qxh/Atropos/script/fpga_session.py"

SIZES = [0, 4, 16, 64]
AB_REQS = 10


def sh(cmd, timeout=180):
    env = os.environ.copy()
    for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"):
        env.pop(k, None)
    return subprocess.run(cmd, shell=True, text=True, capture_output=True, timeout=timeout, env=env)


def gcmd(command, timeout=90):
    r = subprocess.run(
        ["python3", FPGA_SESS, "cmd", command, "--timeout", str(timeout)],
        text=True, capture_output=True,
    )
    return r.returncode, r.stdout, r.stderr


def kill_nginx():
    gcmd("if [ -f /tmp/nginx.pid ]; then busybox kill -9 $(busybox cat /tmp/nginx.pid); fi || true")
    gcmd("busybox killall -9 nginx_mmp_pd_churn || true")
    gcmd("busybox rm -f /tmp/nginx.pid /tmp/nginx_mmp_churn_stats.txt /tmp/nginx_mmp_pd_sweep.txt /tmp/nginx_stdout.log /tmp/nginx_error.log")
    time.sleep(0.3)


def parse_kv(txt):
    d = {}
    for m in re.finditer(r"(\w+)=([0-9.eE+-]+)", txt):
        k, v = m.group(1), m.group(2)
        try:
            d[k] = int(v)
        except ValueError:
            try:
                d[k] = float(v)
            except ValueError:
                d[k] = v
    return d


def write_cfg(cfg_dict):
    lines = "\\n".join(f"{k}={v}" for k, v in cfg_dict.items())
    gcmd(f'printf "{lines}\\n" > /tmp/mmp_churn_cfg')


def start_nginx(cfg_dict):
    kill_nginx()
    write_cfg(cfg_dict)
    gcmd("/tmp/nginx_mmp_pd_churn -p /usr/local/nginx -c /tmp/nginx_req_prof.conf >/tmp/nginx_stdout.log 2>&1 &")
    time.sleep(1.5)
    for _ in range(15):
        r = sh("curl -sk --max-time 8 https://172.16.0.2:8443/0kb.bin -o /dev/null -w '%{http_code}'", timeout=15)
        if r.returncode == 0 and r.stdout.strip() == "200":
            return
        time.sleep(0.6)
    _, out, _ = gcmd("busybox cat /tmp/nginx_stdout.log; busybox cat /tmp/nginx_error.log")
    raise RuntimeError(f"nginx_mmp_pd_churn failed to start ({cfg_dict}):\n{out}")


def delta_stats(a, b):
    keys = [
        "reqs", "req_cpu_cyc", "req_wall_cyc", "calls", "bytes",
        "setup_cyc", "churn_cyc", "wrap_cyc", "cipher_cyc", "td_cyc",
        "pds", "wraps", "victim_flushes", "tbl_bytes",
        "bg_pds", "bg_wraps", "bg_elapsed_cyc",
        "hw_hit", "hw_miss", "walk_loads", "dom_switch", "plb_flush", "hw_fault",
    ]
    return {k: b.get(k, 0) - a.get(k, 0) for k in keys}


def main():
    assert BIN_PATH.exists(), f"Missing {BIN_PATH}"
    print(f"[push] Live-updating {BIN_PATH.name} -> /tmp/nginx_mmp_pd_churn via download_from_host.sh ...", flush=True)
    r = subprocess.run(["python3", FPGA_SESS, "push", str(BIN_PATH), "/tmp/nginx_mmp_pd_churn", "--timeout", "120"], text=True)
    if r.returncode != 0:
        raise RuntimeError("Push failed!")

    gcmd("busybox sed -e 's/worker_processes 3;/worker_processes 1;/' -e 's|include mime.types;|include /usr/local/nginx/conf/mime.types;|' /usr/local/nginx/conf/nginx_mt.conf > /tmp/nginx_req_prof.conf")

    results = {"mode3_sweep": [], "nginx_configs": {}}

    # ------------------------------------------------------------------
    # Part 1: Controlled In-Worker PD-ID Wrap-Around Sweep (Mode 3)
    # ------------------------------------------------------------------
    print("\n=== PART 1: Controlled In-Worker PD-ID Wrap Sweep (pdid_max = 16..65500, 1-core & 4-core OS SMP IPI) ===", flush=True)
    kill_nginx()
    write_cfg({"mode": 3, "pdid_max": 256, "smp_flush": 1})
    gcmd("/tmp/nginx_mmp_pd_churn -p /usr/local/nginx -c /tmp/nginx_req_prof.conf >/tmp/nginx_stdout.log 2>&1 &")
    sweep_txt = ""
    for _ in range(90):
        time.sleep(1.5)
        _, chk, _ = gcmd("if [ -f /tmp/nginx_mmp_pd_sweep.txt ]; then busybox cat /tmp/nginx_mmp_pd_sweep.txt; fi")
        if "SWEEP_FRESH" in chk:
            sweep_txt = chk
            break
    if not sweep_txt:
        _, log_out, _ = gcmd("busybox cat /tmp/nginx_stdout.log /tmp/nginx_error.log 2>/dev/null || true")
        raise RuntimeError(f"Mode 3 sweep did not finish!\n{log_out}")
    print(sweep_txt.strip(), flush=True)
    for line in sweep_txt.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        tag = line.split()[0]
        kv = parse_kv(line)
        kv["tag"] = tag
        results["mode3_sweep"].append(kv)

    # ------------------------------------------------------------------
    # Part 2: Live Nginx HTTPS Evaluation under Rapid PD-ID Consumption
    # ------------------------------------------------------------------
    configs = [
        ("baseline_reuse", "Mode 0: Warm Persistent Worker + Reusable Req PD (0 Churn)",
         {"mode": 0, "pdid_max": 256, "churn_n": 1, "build_tbl": 0, "smp_flush": 0}),
        ("inreq_tmpl_c64_p64_1c", "Mode 1: In-Req Template PD Churn (64 PDs/call, P=64, 1-core flush)",
         {"mode": 1, "pdid_max": 64, "churn_n": 64, "build_tbl": 0, "smp_flush": 0}),
        ("inreq_tmpl_c64_p64_4c", "Mode 1: In-Req Template PD Churn (64 PDs/call, P=64, 4-core SMP shootdown)",
         {"mode": 1, "pdid_max": 64, "churn_n": 64, "build_tbl": 0, "smp_flush": 1}),
        ("inreq_tmpl_c256_p256_4c", "Mode 1: In-Req Template PD Churn (256 PDs/call, P=256 [8-bit], 4-core SMP)",
         {"mode": 1, "pdid_max": 256, "churn_n": 256, "build_tbl": 0, "smp_flush": 1}),
        ("inreq_fresh_c1_p16_4c", "Mode 1: In-Req Full Fresh PD Build (1 PD/call, P=16, 4-core SMP)",
         {"mode": 1, "pdid_max": 16, "churn_n": 1, "build_tbl": 1, "smp_flush": 1}),
        ("victim_bg_p256", "Mode 2: Victim Nginx Worker 0 + Background Rapid Churner (P=256 [8-bit])",
         {"mode": 2, "pdid_max": 256, "churn_n": 1, "build_tbl": 0, "smp_flush": 0}),
        ("victim_bg_p1024", "Mode 2: Victim Nginx Worker 0 + Background Rapid Churner (P=1024 [10-bit Witchel MMP])",
         {"mode": 2, "pdid_max": 1024, "churn_n": 1, "build_tbl": 0, "smp_flush": 0}),
        ("victim_bg_p4096", "Mode 2: Victim Nginx Worker 0 + Background Rapid Churner (P=4096 [12-bit])",
         {"mode": 2, "pdid_max": 4096, "churn_n": 1, "build_tbl": 0, "smp_flush": 0}),
        ("victim_bg_p65500", "Mode 2: Victim Nginx Worker 0 + Background Rapid Churner (P=65500 [full 16-bit])",
         {"mode": 2, "pdid_max": 65500, "churn_n": 1, "build_tbl": 0, "smp_flush": 0}),
    ]

    for key, label, cfg in configs:
        print(f"\n=== {label} ===", flush=True)
        start_nginx(cfg)
        _, st0_txt, _ = gcmd("busybox cat /tmp/nginx_mmp_churn_stats.txt")
        prev = parse_kv(st0_txt)
        cfg_res = {"label": label, "cfg": cfg, "sizes": {}}

        for sz in SIZES:
            ab_cmd = f"ab -k -c 1 -n {AB_REQS} -f TLS1.2 -Z ECDHE-RSA-AES128-GCM-SHA256 https://172.16.0.2:8443/{sz}kb.bin"
            ab_r = sh(ab_cmd, timeout=180)
            if ab_r.returncode != 0:
                raise RuntimeError(f"ab failed ({ab_cmd}):\n{ab_r.stdout}\n{ab_r.stderr}")
            _, st_txt, _ = gcmd("busybox cat /tmp/nginx_mmp_churn_stats.txt")
            cur = parse_kv(st_txt)
            d = delta_stats(prev, cur)
            prev = cur

            reqs = max(1, d["reqs"])
            calls = max(1, d["calls"])
            summ = {
                "delta": d,
                "req_cpu_us": round(d["req_cpu_cyc"] / reqs / 1000.0, 2),
                "cipher_us_per_req": round(d["cipher_cyc"] / reqs / 1000.0, 2),
                "cipher_us_per_call": round(d["cipher_cyc"] / calls / 1000.0, 2),
                "setup_us_per_call": round(d["setup_cyc"] / calls / 1000.0, 2),
                "churn_us_per_call": round(d["churn_cyc"] / calls / 1000.0, 2),
                "wrap_us_per_call": round(d["wrap_cyc"] / calls / 1000.0, 2),
                "miss_per_req": round(d["hw_miss"] / reqs, 1),
                "walk_per_req": round(d["walk_loads"] / reqs, 1),
                "flushes_per_req": round(d["plb_flush"] / reqs, 2),
                "victim_flushes_per_req": round(d["victim_flushes"] / reqs, 2),
                "wraps_total": d["wraps"],
                "bg_wraps": d["bg_wraps"],
                "bg_pds": d["bg_pds"],
                "bg_pds_per_sec": round(d["bg_pds"] / (d["bg_elapsed_cyc"] / 1e9), 1) if d["bg_elapsed_cyc"] > 0 else 0.0,
                "bg_wrap_ms": round((d["bg_elapsed_cyc"] / d["bg_wraps"]) / 1e6, 3) if d["bg_wraps"] > 0 else 0.0,
                "hw_fault": d["hw_fault"],
            }
            cfg_res["sizes"][str(sz)] = summ
            print(
                f"  {sz:2d}KB: req_cpu={summ['req_cpu_us']:8.2f}us cipher/req={summ['cipher_us_per_req']:7.2f}us "
                f"setup/c={summ['setup_us_per_call']:6.2f}us churn/c={summ['churn_us_per_call']:6.2f}us "
                f"wrap/c={summ['wrap_us_per_call']:6.2f}us | miss/req={summ['miss_per_req']:7.1f} "
                f"walk/req={summ['walk_per_req']:8.1f} flsh/req={summ['flushes_per_req']:5.2f} "
                f"vflsh/req={summ['victim_flushes_per_req']:5.2f} bg_wraps={summ['bg_wraps']} "
                f"bg_wrap_ms={summ['bg_wrap_ms']:.3f} fault={summ['hw_fault']}",
                flush=True,
            )

        results["nginx_configs"][key] = cfg_res

    kill_nginx()
    OUT_JSON.write_text(json.dumps(results, indent=2))
    print(f"\n[DONE] Saved MMP PD churn results to {OUT_JSON}", flush=True)


if __name__ == "__main__":
    main()
