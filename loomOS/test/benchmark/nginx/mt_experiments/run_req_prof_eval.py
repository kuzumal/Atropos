#!/usr/bin/env python3
"""
Live VCU118 LoomOS Per-Request Machine Time & Working Set Size Evaluation Runner.
Pushes nginx_req_prof.strip via fpga_session.py (download_from_host.sh) and runs:
  mode 0: Pure LoomOS 1.0 GHz timing + exact software WSS (r->pool, arena, TLS, conn; MMP OFF)
  mode 1: Exact byte-level stack high-water mark via 48 KiB sentinel (MMP OFF)
  mode 2: Hardware 4 KiB-page DATA-only PLB footprint via AstroposMMP (CTL_EN)
  mode 3: Hardware 4 KiB-page CODE+DATA PLB footprint via AstroposMMP (CTL_EN | CTL_EXEC_EN)
"""

import json
import os
import re
import statistics
import subprocess
import time
from pathlib import Path

EXP_DIR = Path(__file__).resolve().parent
BIN_PATH = EXP_DIR / "bin" / "nginx_req_prof.strip"
OUT_JSON = EXP_DIR / "fpga_req_prof_results.json"
FPGA_SESS = "/home/qxh/Atropos/script/fpga_session.py"

SIZES_ALL = [0, 1, 4, 16, 64, 128]
SIZES_SUB = [0, 4, 16, 64, 128]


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


def kill_nginx():
    gcmd("if [ -f /tmp/nginx.pid ]; then busybox kill -9 $(busybox cat /tmp/nginx.pid); fi || true")
    gcmd("busybox killall -9 nginx_req_prof || true")
    gcmd("busybox rm -f /tmp/nginx.pid /tmp/nginx_req_prof.log /tmp/nginx_stdout.log /tmp/nginx_error.log")
    time.sleep(0.3)


def parse_log(txt):
    meta = {}
    hs = []
    reqs = []
    for line in txt.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        tag = parts[0]
        kv = {}
        for tok in parts[1:]:
            if "=" not in tok:
                continue
            k, v = tok.split("=", 1)
            try:
                kv[k] = int(v)
            except ValueError:
                kv[k] = v
        if tag == "META":
            meta = kv
        elif tag == "HS":
            hs.append(kv)
        elif tag == "REQ":
            reqs.append(kv)
    return meta, hs, reqs


def start_nginx(mode):
    kill_nginx()
    gcmd(f"echo {mode} > /tmp/req_prof_mode")
    gcmd("/tmp/nginx_req_prof -p /usr/local/nginx -c /tmp/nginx_req_prof.conf >/tmp/nginx_stdout.log 2>&1 &")
    time.sleep(1.5)
    for _ in range(12):
        r = sh("curl -s --max-time 6 http://172.16.0.2:8080/0kb.bin -o /dev/null -w '%{http_code}'", timeout=12)
        if r.returncode == 0 and r.stdout.strip() == "200":
            return True
        time.sleep(0.6)
    _, out, _ = gcmd("busybox cat /tmp/nginx_stdout.log; busybox cat /tmp/nginx_error.log")
    raise RuntimeError(f"nginx_req_prof mode={mode} failed to start:\n{out}")


def run_ab(proto, sz, n, keepalive=True):
    kflag = "-k " if keepalive else ""
    if proto == "http":
        cmd = f"ab {kflag}-c 1 -n {n} http://172.16.0.2:8080/{sz}kb.bin"
    else:
        cmd = f"ab {kflag}-c 1 -n {n} -f TLS1.2 -Z ECDHE-RSA-AES128-GCM-SHA256 https://172.16.0.2:8443/{sz}kb.bin"
    r = sh(cmd, timeout=180)
    if r.returncode != 0:
        raise RuntimeError(f"ab failed ({cmd}):\n{r.stdout}\n{r.stderr}")
    return r.stdout


def summarize_recs(recs):
    if not recs:
        return {}
    # Prefer steady-state keep-alive requests (creq >= 2) if present
    steady = [r for r in recs if r.get("creq", 1) >= 2]
    use = steady if steady else recs

    def med(key):
        return statistics.median([r[key] for r in use])

    def avg(key):
        return sum(r[key] for r in use) / len(use)

    return {
        "n_total": len(recs),
        "n_steady": len(use),
        "sent_bytes": int(med("sent")),
        "epoll_ev_med": med("ev"),
        "cpu_us_med": round(med("cpu") / 1000.0, 3),
        "cpu_us_mean": round(avg("cpu") / 1000.0, 3),
        "wall_us_med": round(med("wall") / 1000.0, 3),
        "recv_us_med": round(med("recv") / 1000.0, 3),
        "cipher_us_med": round(med("cipher") / 1000.0, 3),
        "other_us_med": round((med("cpu") - med("cipher")) / 1000.0, 3),
        "cipher_calls_med": med("ccalls"),
        "cipher_bytes_med": int(med("cbytes")),
        "cipher_max_out_med": int(med("cmax")),
        "rpool_blocks": int(med("rblk")),
        "rpool_alloc_b": int(med("ralloc")),
        "rpool_used_b": int(med("rused")),
        "rpool_large_cnt": int(med("lcnt")),
        "rpool_large_b": int(med("lbytes")),
        "arena_alloc_cnt": int(med("acnt")),
        "arena_alloc_b": int(med("abytes")),
        "arena_peak_b": int(med("apeak")),
        "priv_4k_pages": int(med("ppages")),
        "tls_4k_pages": int(med("tpages")),
        "stack_hwm_b": int(max(r["stack"] for r in use)),
        "mmp_hit_med": int(med("mhit")),
        "mmp_miss_med": int(med("mmiss")),
        "mmp_walk_med": int(med("mwalk")),
        "mmp_mem_ops_med": int(med("mhit") + med("mmiss")),
    }


def main():
    assert BIN_PATH.exists(), f"Missing {BIN_PATH}"
    print(f"[push] Pushing {BIN_PATH.name} -> /tmp/nginx_req_prof via download_from_host.sh ...", flush=True)
    r = subprocess.run(["python3", FPGA_SESS, "push", str(BIN_PATH), "/tmp/nginx_req_prof", "--timeout", "120"], text=True)
    if r.returncode != 0:
        raise RuntimeError("Push failed")

    # Create 1-worker config derived from nginx_mt.conf (keep absolute mime.types path)
    gcmd("busybox sed -e 's/worker_processes 3;/worker_processes 1;/' -e 's|include mime.types;|include /usr/local/nginx/conf/mime.types;|' /usr/local/nginx/conf/nginx_mt.conf > /tmp/nginx_req_prof.conf")

    results = {"modes": {}}

    mode_plan = [
        (0, "Pure Timing + Software WSS (MMP OFF)", SIZES_ALL, 10),
        (1, "Exact Stack High-Water Mark (48KiB Sentinel, MMP OFF)", SIZES_SUB, 4),
        (2, "Hardware 4KiB-Page DATA-Only PLB WSS (AstroposMMP CTL_EN)", SIZES_ALL, 4),
        (3, "Hardware 4KiB-Page CODE+DATA PLB WSS (AstroposMMP CTL_EN|EXEC_EN)", SIZES_SUB, 4),
    ]

    for mode, desc, sizes, nreq in mode_plan:
        print(f"\n=== MODE {mode}: {desc} ===", flush=True)
        start_nginx(mode)
        # Read baseline warmup request count
        _, log0, _ = gcmd("busybox cat /tmp/nginx_req_prof.log")
        meta, hs_prev, req_prev = parse_log(log0)
        cursor_req = len(req_prev)
        cursor_hs = len(hs_prev)

        mode_data = {"label": desc, "meta": meta, "http": {}, "https": {}, "handshakes": []}

        for proto in ("http", "https"):
            for sz in sizes:
                run_ab(proto, sz, nreq, keepalive=True)
                _, log_txt, _ = gcmd("busybox cat /tmp/nginx_req_prof.log")
                _, hs_all, req_all = parse_log(log_txt)
                batch_reqs = req_all[cursor_req:]
                batch_hs = hs_all[cursor_hs:]
                cursor_req = len(req_all)
                cursor_hs = len(hs_all)

                summ = summarize_recs(batch_reqs)
                mode_data[proto][str(sz)] = {"summary": summ, "raw": batch_reqs}
                if batch_hs:
                    for h in batch_hs:
                        h["tag"] = f"{proto}_{sz}kb"
                    mode_data["handshakes"].extend(batch_hs)
                print(
                    f"  {proto.upper():5s} {sz:3d}KB: cpu={summ.get('cpu_us_med',0):8.2f}us "
                    f"wall={summ.get('wall_us_med',0):8.2f}us cipher={summ.get('cipher_us_med',0):8.2f}us "
                    f"other={summ.get('other_us_med',0):7.2f}us | rused={summ.get('rpool_used_b',0):6d}B "
                    f"apeak={summ.get('arena_peak_b',0):6d}B ppages={summ.get('priv_4k_pages',0):2d} "
                    f"tpages={summ.get('tls_4k_pages',0):2d} stack={summ.get('stack_hwm_b',0):5d}B "
                    f"mmiss={summ.get('mmp_miss_med',0):5d} memops={summ.get('mmp_mem_ops_med',0):7d}",
                    flush=True,
                )

        # In mode 0 and mode 1, run 4 extra cold non-keepalive HTTPS 0KB handshakes
        if mode in (0, 1):
            run_ab("https", 0, 4, keepalive=False)
            _, log_txt, _ = gcmd("busybox cat /tmp/nginx_req_prof.log")
            _, hs_all, req_all = parse_log(log_txt)
            extra_hs = hs_all[cursor_hs:]
            for h in extra_hs:
                h["tag"] = "https_cold_0kb"
            mode_data["handshakes"].extend(extra_hs)
            hs_https = [h for h in mode_data["handshakes"] if h.get("https") == 1]
            if hs_https:
                hs_cpu_med = statistics.median([h["cpu"] for h in hs_https]) / 1000.0
                hs_wall_med = statistics.median([h["wall"] for h in hs_https]) / 1000.0
                conn_live_med = statistics.median([h["live_b"] for h in hs_https])
                conn_peak_med = statistics.median([h["peak_b"] for h in hs_https])
                conn_pg_med = statistics.median([h["pages"] for h in hs_https])
                hs_stk = max(h["stack_hwm"] for h in hs_https)
                print(
                    f"  [TLS HANDSHAKE n={len(hs_https)}] cpu_med={hs_cpu_med:.2f}us wall_med={hs_wall_med:.2f}us "
                    f"conn_live={conn_live_med:.0f}B conn_peak={conn_peak_med:.0f}B "
                    f"conn_pages={conn_pg_med:.0f} stack_hwm={hs_stk}B",
                    flush=True,
                )

        results["modes"][str(mode)] = mode_data

    kill_nginx()
    OUT_JSON.write_text(json.dumps(results, indent=2))
    print(f"\n[DONE] Saved results to {OUT_JSON}", flush=True)


if __name__ == "__main__":
    main()
