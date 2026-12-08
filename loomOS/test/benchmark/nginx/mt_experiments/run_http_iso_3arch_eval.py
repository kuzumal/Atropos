#!/usr/bin/env python3
"""
3-Architecture In-Memory HTTP Nginx WSS & Pure Isolation Overhead Runner.
Evaluates AstroposMMP (--no-flash first!), AtroposV2 (Segment), and AtroposMPK
on live VCU118 silicon using the EXACT SAME 0-RVC binary (nginx_http_iso_unified.strip)
pushed via download_from_host.sh.
"""

import json
import re
import subprocess
import sys
import time
from pathlib import Path

EXP_DIR = Path(__file__).resolve().parent
BIN_PATH = EXP_DIR / "bin" / "nginx_http_iso_unified.strip"
CONF_PATH = EXP_DIR / "nginx_inmem.conf"
OUT_JSON = EXP_DIR / "fpga_http_iso_3arch_results.json"
FPGA_SESS = "/home/qxh/Atropos/script/fpga_session.py"

BITSTREAMS = {
    "mmp": "/home/qxh/Atropos/chipyard/sims/firesim/deploy/results-build/2026-12-05--20-21-35-AstroposMMP/cl_xilinx_vcu118-firesim-FireSim-FireSimAstroposMMPConfig-BaseXilinxVCU118Config/xilinx_vcu118/firesim.bit",
    "v2":  "/home/qxh/Atropos/chipyard/sims/firesim/deploy/results-build/2026-12-04--13-32-54-AtroposV2/cl_xilinx_vcu118-firesim-FireSim-FireSimAtroposV2Config-BaseXilinxVCU118Config/xilinx_vcu118/firesim.bit",
    "mpk": "/home/qxh/Atropos/chipyard/sims/firesim/deploy/results-build/2026-12-05--11-07-41-AtroposMPK/cl_xilinx_vcu118-firesim-FireSim-FireSimAtroposMPKConfig-BaseXilinxVCU118Config/xilinx_vcu118/firesim.bit",
}


def gcmd(command, timeout=60):
    r = subprocess.run(
        ["python3", FPGA_SESS, "cmd", command, "--timeout", str(timeout)],
        text=True, capture_output=True,
    )
    return r.returncode, r.stdout, r.stderr


def parse_kv(line):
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


def run_one_arch(arch, no_flash=False):
    print(f"\n==================== ARCH: {arch.upper()} ====================", flush=True)
    subprocess.run(["python3", FPGA_SESS, "stop"], check=False)
    subprocess.run("sudo pkill -9 -x FireSim-xilinx_ 2>/dev/null || true", shell=True)
    subprocess.run("sudo pkill -9 -x switch0 2>/dev/null || true", shell=True)

    start_cmd = ["python3", FPGA_SESS, "start"]
    if no_flash:
        start_cmd.append("--no-flash")
    else:
        start_cmd += ["--bitstream", BITSTREAMS[arch]]
    r = subprocess.run(start_cmd, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"Failed to start FPGA session for {arch}")

    r1 = subprocess.run(["python3", FPGA_SESS, "push", str(BIN_PATH), "/tmp/nginx_http_iso_unified", "--timeout", "120"], text=True)
    r2 = subprocess.run(["python3", FPGA_SESS, "push", str(CONF_PATH), "/tmp/nginx_inmem.conf", "--timeout", "60"], text=True)
    if r1.returncode != 0 or r2.returncode != 0:
        raise RuntimeError(f"Push failed for {arch}")

    gcmd(f"echo {arch} > /tmp/http_iso_arch")
    gcmd("busybox rm -f /tmp/nginx_inmem.pid /tmp/nginx_http_iso_results.txt /tmp/nginx_inmem_stdout.log /tmp/nginx_inmem_error.log")
    gcmd("/tmp/nginx_http_iso_unified -p /usr/local/nginx -c /tmp/nginx_inmem.conf >/tmp/nginx_inmem_stdout.log 2>&1 &")

    txt = ""
    for i in range(360):
        time.sleep(2.0)
        _, chk, _ = gcmd("if [ -f /tmp/nginx_http_iso_results.txt ]; then busybox cat /tmp/nginx_http_iso_results.txt; fi")
        if "TRIAL " in chk:
            txt = chk
            break
        if i % 10 == 9:
            _, ps_out, _ = gcmd("busybox ps | busybox grep nginx_http_iso || true")
            print(f"  [{arch} wait {(i+1)*2}s] {ps_out.strip()}", flush=True)
            if "nginx_http_iso" not in ps_out:
                # Re-check results file AFTER seeing process exited (prevents exit-race!)
                _, chk2, _ = gcmd("if [ -f /tmp/nginx_http_iso_results.txt ]; then busybox cat /tmp/nginx_http_iso_results.txt; fi")
                if "TRIAL " in chk2:
                    txt = chk2
                    break
                _, logs, _ = gcmd("if [ -f /tmp/nginx_inmem_stdout.log ]; then busybox cat /tmp/nginx_inmem_stdout.log; fi; if [ -f /tmp/nginx_inmem_error.log ]; then busybox cat /tmp/nginx_inmem_error.log; fi")
                if "TRIAL " in logs:
                    txt = logs
                    break
                raise RuntimeError(f"[{arch}] Exited without output!\n{logs}")
    if not txt:
        raise RuntimeError(f"[{arch}] Timed out waiting for results!")

    print(txt.strip(), flush=True)
    meta = {}
    trials = []
    for line in txt.splitlines():
        line = line.strip()
        if line.startswith("META "):
            meta = parse_kv(line)
        elif line.startswith("TRIAL "):
            trials.append(parse_kv(line))
    return {"meta": meta, "trials": trials, "raw": txt}


def main():
    assert BIN_PATH.exists(), f"Missing {BIN_PATH}"
    assert CONF_PATH.exists(), f"Missing {CONF_PATH}"

    arches = sys.argv[1:] if len(sys.argv) > 1 else ["mmp", "v2", "mpk"]
    data = json.loads(OUT_JSON.read_text()) if OUT_JSON.exists() else {}

    try:
        for idx, arch in enumerate(arches):
            # AstroposMMP is already flashed on VCU118 if it's first!
            no_flash = (idx == 0 and arch == "mmp")
            data[arch] = run_one_arch(arch, no_flash=no_flash)
            OUT_JSON.write_text(json.dumps(data, indent=2))
            print(f"[saved] {arch} -> {OUT_JSON}", flush=True)
    finally:
        subprocess.run(["python3", FPGA_SESS, "stop"], check=False)
        subprocess.run("sudo pkill -9 -x FireSim-xilinx_ 2>/dev/null || true", shell=True)
        subprocess.run("sudo pkill -9 -x switch0 2>/dev/null || true", shell=True)


if __name__ == "__main__":
    main()
