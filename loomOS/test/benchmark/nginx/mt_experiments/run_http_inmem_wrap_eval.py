#!/usr/bin/env python3
"""
In-Memory Pre-Synthesized HTTP Nginx MMP PD-ID Wrap-Around Analysis Runner.
Pushes nginx_http_inmem_wrap.strip via download_from_host.sh (fpga_session.py push),
generates /tmp/nginx_inmem.conf (with in-memory /mem0 and /mem4k endpoints),
runs the controlled With-Wrap vs Without-Wrap benchmark on VCU118, and parses
all metrics into fpga_http_inmem_wrap_results.json.
"""

import json
import re
import subprocess
import time
from pathlib import Path

EXP_DIR = Path(__file__).resolve().parent
BIN_PATH = EXP_DIR / "bin" / "nginx_http_inmem_wrap.strip"
OUT_JSON = EXP_DIR / "fpga_http_inmem_wrap_results.json"
FPGA_SESS = "/home/qxh/Atropos/script/fpga_session.py"


def gcmd(command, timeout=60):
    r = subprocess.run(
        ["python3", FPGA_SESS, "cmd", command, "--timeout", str(timeout)],
        text=True, capture_output=True,
    )
    return r.returncode, r.stdout, r.stderr


def parse_line(line):
    d = {}
    for m in re.finditer(r"(\w+)=([^\s]+)", line):
        k, v = m.group(1), m.group(2)
        try:
            d[k] = int(v)
        except ValueError:
            try:
                d[k] = float(v)
            except ValueError:
                d[k] = v
    return d


def main():
    assert BIN_PATH.exists(), f"Missing {BIN_PATH}"
    print(f"[push] Pushing {BIN_PATH.name} -> /tmp/nginx_http_inmem_wrap via download_from_host.sh ...", flush=True)
    r = subprocess.run(["python3", FPGA_SESS, "push", str(BIN_PATH), "/tmp/nginx_http_inmem_wrap", "--timeout", "120"], text=True)
    if r.returncode != 0:
        raise RuntimeError("Push failed!")

    # Create clean in-memory HTTP config serving cached static /0kb.bin and /4kb.bin
    conf_host = EXP_DIR / "nginx_inmem.conf"
    conf_host.write_text("""user root;
daemon off;
master_process on;
worker_processes 1;
pid /tmp/nginx_inmem.pid;
error_log /tmp/nginx_inmem_error.log warn;

events {
    worker_connections 256;
    use epoll;
    accept_mutex off;
}

http {
    default_type application/octet-stream;
    access_log off;
    sendfile off;
    tcp_nopush off;
    tcp_nodelay off;
    keepalive_timeout 65;
    keepalive_requests 1000000;
    open_file_cache max=64 inactive=60s;
    open_file_cache_valid 60s;
    open_file_cache_min_uses 1;

    server {
        listen 127.0.0.1:8080;
        server_name _;
        root /usr/local/nginx/html;

        location / {
            index index.html;
        }
    }
}
""")
    print("[push] Pushing nginx_inmem.conf -> /tmp/nginx_inmem.conf ...", flush=True)
    r2 = subprocess.run(["python3", FPGA_SESS, "push", str(conf_host), "/tmp/nginx_inmem.conf", "--timeout", "60"], text=True)
    if r2.returncode != 0:
        raise RuntimeError("Config push failed!")

    gcmd("busybox killall -9 nginx_http_inmem_wrap || true")
    gcmd("busybox rm -f /tmp/nginx_inmem.pid /tmp/nginx_http_wrap_results.txt /tmp/nginx_inmem_stdout.log /tmp/nginx_inmem_error.log")

    print("[run] Starting in-memory HTTP Nginx wrap-around suite (2048 real HTTP reqs per trial) ...", flush=True)
    gcmd("/tmp/nginx_http_inmem_wrap -p /usr/local/nginx -c /tmp/nginx_inmem.conf >/tmp/nginx_inmem_stdout.log 2>&1 &")

    txt = ""
    for i in range(180):
        time.sleep(1.5)
        _, chk, _ = gcmd("if [ -f /tmp/nginx_http_wrap_results.txt ]; then busybox cat /tmp/nginx_http_wrap_results.txt; fi")
        if "TRIAL " in chk:
            txt = chk
            break
        if i % 10 == 9:
            _, ps_out, _ = gcmd("busybox ps | busybox grep nginx_http_inmem || true")
            print(f"  [wait {(i+1)*1.5:.0f}s] {ps_out.strip()}", flush=True)
            if "nginx_http_inmem" not in ps_out:
                _, std_out, _ = gcmd("if [ -f /tmp/nginx_inmem_stdout.log ]; then busybox cat /tmp/nginx_inmem_stdout.log; fi; if [ -f /tmp/nginx_inmem_error.log ]; then busybox cat /tmp/nginx_inmem_error.log; fi")
                raise RuntimeError(f"Benchmark exited without results!\n{ps_out}\n{std_out}")

    if not txt:
        raise RuntimeError("Timed out waiting for /tmp/nginx_http_wrap_results.txt")

    gcmd("busybox killall -9 nginx_http_inmem_wrap || true")
    print("\n=== RAW BENCHMARK OUTPUT ===", flush=True)
    print(txt.strip(), flush=True)

    trials = []
    for line in txt.splitlines():
        line = line.strip()
        if line.startswith("TRIAL "):
            trials.append(parse_line(line))

    OUT_JSON.write_text(json.dumps({"trials": trials, "raw": txt}, indent=2))
    print(f"\n[DONE] Parsed {len(trials)} trials -> {OUT_JSON}", flush=True)


if __name__ == "__main__":
    main()
