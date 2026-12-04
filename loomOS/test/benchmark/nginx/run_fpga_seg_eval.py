#!/usr/bin/env python3
"""
Live AtroposV1 VCU118 FPGA evaluation of fine-grained hardware segment isolation
on Nginx 1.24.0 + OpenSSL 1.1.1w (ERIM HTTPS TLSv1.2 ECDHE-RSA-AES128-GCM-SHA256).

Runs:
  1. Heartbleed-style same-4KB-page TLS key isolation security test (seg_security_test).
  2. End-to-end Nginx HTTPS ApacheBench sweep across:
       ERIM_SEG_MODE=0: Baseline HTTPS (isolation OFF)
       ERIM_SEG_MODE=1: Real 8-slot HW isolation (5 segments, 0 spill expected)
       ERIM_SEG_MODE=2: 10-segment spill stress (8 HW + 2 spilled to mem table)
       ERIM_SEG_MODE=3: 12-segment spill stress (8 HW + 4 spilled to mem table)
  Collects per-size ab throughput/latency + hardware SegmentUnit counters
  (hw_hit, hw_miss, hit_rate, hw_refill, hw_spill, hw_fault, tbl_len) and
  software working-set segment statistics (/tmp/nginx_seg_stats.txt).
"""

import json
import os
import pty
import re
import select
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

RUN_DIR = Path("/home/qxh/FIRESIM_RUNS_DIR/sim_slot_0")
SW_DIR = Path("/home/qxh/FIRESIM_RUNS_DIR/switch_slot_0")
KERNEL_BIN = Path("/home/qxh/Atropos/chipyard/software/firemarshal/images/firechip/threadlet/threadlet-bin")
TARGET_BIN = RUN_DIR / "threadlet0-threadlet-bin"
OUT_JSON = Path("/home/qxh/Atropos/loomOS/test/benchmark/nginx/fpga_seg_eval_results.json")

SIZES = [0, 1, 4, 16, 64, 128]
AB_CONC = 4
AB_REQS = 20
MODES = [
    (0, "Baseline (OFF)"),
    (1, "HW 8-slot (5 segs)"),
    (2, "10-seg spill (+2 mem)"),
    (3, "12-seg spill (+4 mem)"),
]


def sh(cmd, check=False, timeout=120):
    return subprocess.run(cmd, shell=True, text=True, capture_output=True, timeout=timeout, check=check)


def parse_kv_line(line):
    d = {}
    for m in re.finditer(r"(\w+)=([^\s]+)", line):
        k, v = m.group(1), m.group(2)
        if v.startswith("0x"):
            try:
                d[k] = int(v, 16)
                continue
            except ValueError:
                pass
        if v.endswith("%"):
            try:
                d[k] = float(v[:-1])
                continue
            except ValueError:
                pass
        try:
            d[k] = int(v)
        except ValueError:
            d[k] = v
    return d


def parse_ab(txt):
    def get_float(pat):
        m = re.search(pat, txt)
        return float(m.group(1)) if m else None

    def get_int(pat):
        m = re.search(pat, txt)
        return int(m.group(1)) if m else None

    return {
        "complete": get_int(r"Complete requests:\s+(\d+)"),
        "failed": get_int(r"Failed requests:\s+(\d+)"),
        "non2xx": get_int(r"Non-2xx responses:\s+(\d+)") or 0,
        "rps": get_float(r"Requests per second:\s+([0-9.]+)"),
        "mean_ms": get_float(r"Time per request:\s+([0-9.]+)\s+\[ms\]\s+\(mean\)"),
        "transfer_kbps": get_float(r"Transfer rate:\s+([0-9.]+)"),
        "time_taken_s": get_float(r"Time taken for tests:\s+([0-9.]+)"),
    }


class FpgaConsole:
    def __init__(self, master_fd):
        self.fd = master_fd
        self.buf = ""

    def drain(self, timeout=0.5):
        end = time.time() + timeout
        out = []
        while time.time() < end:
            r, _, _ = select.select([self.fd], [], [], max(0.05, end - time.time()))
            if not r:
                break
            try:
                chunk = os.read(self.fd, 4096).decode("utf-8", errors="replace")
                if not chunk:
                    break
                out.append(chunk)
                self.buf += chunk
            except OSError:
                break
        return "".join(out)

    def wait_for(self, pattern, timeout=60):
        end = time.time() + timeout
        acc = ""
        while time.time() < end:
            r, _, _ = select.select([self.fd], [], [], 0.25)
            if r:
                try:
                    chunk = os.read(self.fd, 4096).decode("utf-8", errors="replace")
                    if not chunk:
                        break
                    acc += chunk
                    self.buf += chunk
                    if re.search(pattern, acc):
                        return acc
                except OSError:
                    break
        raise TimeoutError(f"Timeout waiting for {pattern!r}. Tail:\n{acc[-1200:]}")

    def write_slow(self, text):
        data = text.encode("utf-8")
        for i in range(0, len(data), 4):
            os.write(self.fd, data[i : i + 4])
            time.sleep(0.015)

    def cmd(self, command, timeout=30):
        tag = str(int(time.time() * 1000) % 1000000)
        marker = f"__DONE_{tag}__"
        self.drain(0.25)
        # Split marker in shell command so PTY echo never matches wait_for(marker),
        # and avoid '&;' syntax error when command ends with '&'.
        sep = " " if command.rstrip().endswith("&") else "; "
        full = f"{command}{sep}echo __DONE_''{tag}__\n"
        self.write_slow(full)
        out = self.wait_for(re.escape(marker), timeout=timeout)
        # Strip echoed first line and trailing marker line
        lines = out.replace("\r\n", "\n").replace("\r", "\n").splitlines()
        cleaned = [ln for ln in lines if marker not in ln and f"__DONE_''{tag}__" not in ln]
        return "\n".join(cleaned)


def main():
    assert KERNEL_BIN.exists(), f"Missing {KERNEL_BIN}"
    assert (RUN_DIR / "FireSim-xilinx_vcu118").exists(), f"Missing FireSim driver in {RUN_DIR}"
    assert Path("/dev/xdma0_user").exists(), "Missing /dev/xdma0_user"

    shutil.copy2(KERNEL_BIN, TARGET_BIN)
    print(f"[setup] Copied {KERNEL_BIN} -> {TARGET_BIN} ({TARGET_BIN.stat().st_size} bytes)", flush=True)

    # Clean stale shared memory ports and ARP table
    sh("sudo pkill -9 -f 'FireSim-xilinx_vcu118|switch0' 2>/dev/null || true")
    sh("sudo rm -f /dev/shm/port_nts* /dev/shm/port_stn* /dev/shm/port_stats* /dev/shm/port_s2c* /dev/shm/port_c2s*")
    sh("sudo ip neigh flush dev tap0 2>/dev/null || true")
    time.sleep(0.5)

    # Reset FPGA state cleanly by reflashing AtroposV1 bitstream via xvsec + reloading xdma (poll_mode=1)
    bit_path = RUN_DIR / "xilinx_vcu118" / "firesim.bit"
    assert bit_path.exists(), f"Missing bitstream {bit_path}"
    print(f"[fpga] Resetting VCU118 FPGA with {bit_path}...", flush=True)
    sh("sudo rmmod xdma 2>/dev/null || true")
    sh("sudo /usr/local/bin/firesim-load-xvsec-module 2>/dev/null || true")
    r_flash = sh(f"sudo /usr/local/bin/firesim-xvsecctl-flash-fpga 0x01 0x00 0x1 {bit_path}", timeout=60)
    if r_flash.returncode != 0:
        raise RuntimeError(f"FPGA flash failed:\n{r_flash.stdout}\n{r_flash.stderr}")
    r_xdma = sh("sudo modprobe xdma poll_mode=1 && sudo chmod 666 /dev/xdma*", timeout=30)
    if r_xdma.returncode != 0:
        # PCIe BAR recovery if needed
        sh("echo 1 | sudo tee /sys/bus/pci/devices/0000:01:00.0/remove >/dev/null && sleep 0.5 && echo 1 | sudo tee /sys/bus/pci/rescan >/dev/null && sleep 0.5 && sudo rmmod xdma 2>/dev/null; sudo modprobe xdma poll_mode=1 && sudo chmod 666 /dev/xdma*")
    sh("sudo /usr/local/bin/firesim-change-pcie-perms 0000:01:00.0 2>/dev/null || true")
    assert Path("/dev/xdma0_h2c_0").exists(), "xdma device missing after flash"
    print("[fpga] VCU118 reset & xdma ready!", flush=True)

    sw_log = open("/tmp/fpga_seg_switch.log", "w")
    sim_log = open("/tmp/fpga_seg_uart.log", "w")
    sw_proc = None
    sim_proc = None
    master_fd = None

    results = {"security_test": {}, "modes": {}}

    try:
        # 1. Start switch0 with exact FireSim arguments (linklatency=6405, switchlatency=10, bw=200)
        sw_proc = subprocess.Popen(
            ["sudo", "./switch0", "6405", "10", "200"],
            cwd=str(SW_DIR),
            stdout=sw_log,
            stderr=subprocess.STDOUT,
            preexec_fn=os.setsid,
        )
        time.sleep(1.5)
        assert sw_proc.poll() is None, "switch0 exited prematurely!"

        # 2. Start FireSim-xilinx_vcu118 on a PTY with exact sim-run.sh arguments
        master_fd, slave_fd = pty.openpty()
        sim_cmd = [
            "sudo",
            "./FireSim-xilinx_vcu118",
            "+permissive",
            "+macaddr0=00:12:6D:00:00:02",
            "+blkdev0=threadlet0-threadlet.img",
            "+niclog0=niclog0",
            "+blkdev-log0=blkdev-log0",
            "+trace-select=1",
            "+trace-start=0",
            "+trace-end=-1",
            "+trace-output-format=0",
            "+dwarf-file-name=threadlet0-threadlet-bin-dwarf",
            "+autocounter-readrate=0",
            "+autocounter-filename-base=AUTOCOUNTERFILE",
            "+print-start=0",
            "+print-end=-1",
            "+linklatency0=6405",
            "+netbw0=200",
            "+shmemportname0=0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            "+domain=0x0000",
            "+bus=0x01",
            "+device=0x00",
            "+function=0x0",
            "+bar=0x0",
            "+pci-vendor=0x10ee",
            "+pci-device=0x903f",
            "+permissive-off",
            "+prog0=threadlet0-threadlet-bin",
        ]
        sim_proc = subprocess.Popen(
            sim_cmd,
            cwd=str(RUN_DIR),
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            preexec_fn=os.setsid,
        )
        os.close(slave_fd)

        con = FpgaConsole(master_fd)
        print("[boot] Waiting for LoomOS shell on AtroposV1 FPGA...", flush=True)
        boot_out = con.wait_for(r"~ # ", timeout=90)
        sim_log.write(boot_out)
        sim_log.flush()
        time.sleep(0.5)
        con.drain(0.5)
        print("[boot] LoomOS shell ready!", flush=True)

        # Check files present
        ls_out = con.cmd("ls -lh /usr/local/nginx /usr/local/nginx/sbin/nginx")
        sim_log.write(ls_out)
        print("[check] Guest nginx binaries:\n" + ls_out.strip(), flush=True)

        # =====================================================================
        # EXPERIMENT 1: Live Heartbleed Same-4KB-Page TLS Key Isolation Test
        # =====================================================================
        print("\n=== [EXP 1] Running /usr/local/nginx/seg_security_test on AtroposV1 ===", flush=True)
        sec_out = con.cmd("/usr/local/nginx/seg_security_test", timeout=30)
        sim_log.write(sec_out)
        sim_log.flush()
        print(sec_out.strip(), flush=True)
        results["security_test"] = {
            "passed": "ALL 3/3 PASSED" in sec_out,
            "output": sec_out,
        }

        # =====================================================================
        # EXPERIMENT 2: Nginx ERIM HTTPS Benchmark across Modes 0, 1, 2, 3
        # =====================================================================
        for mode, label in MODES:
            print(f"\n=== [EXP 2] Mode {mode}: {label} ===", flush=True)
            con.cmd("if [ -f /tmp/nginx.pid ]; then kill $(cat /tmp/nginx.pid); fi")
            time.sleep(0.5)
            con.cmd(f"rm -f /tmp/nginx.pid /tmp/nginx_seg_stats.txt /tmp/nginx_error.log /tmp/nginx_stdout.log; echo {mode} > /tmp/erim_seg_mode; /usr/local/nginx/seg_stat reset")
            time.sleep(0.3)

            # Start nginx in background with ERIM_SEG_MODE
            start_out = con.cmd(f"ERIM_SEG_MODE={mode} /usr/local/nginx/start_erim_nginx.sh >/tmp/nginx_stdout.log 2>&1 &")
            sim_log.write(start_out)
            time.sleep(1.5)

            # Verify HTTPS responds via warmup curl (also populates ARP)
            warm_ok = False
            for attempt in range(10):
                c = sh("curl -sk --noproxy '*' --max-time 8 https://172.16.0.2:8443/0kb.bin -o /dev/null -w '%{http_code}'")
                if c.returncode == 0 and c.stdout.strip() == "200":
                    warm_ok = True
                    break
                time.sleep(1.0)
            if not warm_ok:
                err_out = con.cmd("cat /tmp/nginx_stdout.log; cat /tmp/nginx_error.log; /usr/local/nginx/seg_stat")
                print(f"[ERROR] Mode {mode} warmup failed! Guest logs:\n{err_out}", flush=True)
                sim_log.write(err_out)
                results["modes"][str(mode)] = {"label": label, "error": "warmup_failed", "logs": err_out}
                continue

            warm_stat = con.cmd("/usr/local/nginx/seg_stat")
            print(f"  [warmup] {warm_stat.strip()}", flush=True)
            warm_sw = con.cmd("if [ -f /tmp/nginx_seg_stats.txt ]; then cat /tmp/nginx_seg_stats.txt; fi")
            if warm_sw.strip():
                print(f"  [warmup sw] {warm_sw.strip()}", flush=True)

            mode_res = {
                "label": label,
                "sizes": {},
            }

            prev_hw = parse_kv_line(warm_stat)

            for sz in SIZES:
                url = f"https://172.16.0.2:8443/{sz}kb.bin"
                ab_cmd = (
                    f"ab -k -c {AB_CONC} -n {AB_REQS} "
                    f"-f TLS1.2 -Z ECDHE-RSA-AES128-GCM-SHA256 {url}"
                )
                ab_p = sh(ab_cmd, timeout=120)
                ab_m = parse_ab(ab_p.stdout)

                st_out = con.cmd("/usr/local/nginx/seg_stat")
                sim_log.write(st_out)
                cur_hw = parse_kv_line(st_out)

                dhit = cur_hw.get("hw_hit", 0) - prev_hw.get("hw_hit", 0)
                dmiss = cur_hw.get("hw_miss", 0) - prev_hw.get("hw_miss", 0)
                drefill = cur_hw.get("hw_refill", 0) - prev_hw.get("hw_refill", 0)
                dspill = cur_hw.get("hw_spill", 0) - prev_hw.get("hw_spill", 0)
                dfault = cur_hw.get("hw_fault", 0) - prev_hw.get("hw_fault", 0)
                dtot = dhit + dmiss
                dhit_rate = (100.0 * dhit / dtot) if dtot > 0 else 100.0
                prev_hw = cur_hw

                mode_res["sizes"][str(sz)] = {
                    "ab": ab_m,
                    "delta_hw": {
                        "hit": dhit,
                        "miss": dmiss,
                        "hit_rate": round(dhit_rate, 4),
                        "refill": drefill,
                        "spill": dspill,
                        "fault": dfault,
                    },
                }
                print(
                    f"  [{sz:3d}KB] rps={ab_m['rps']} mean={ab_m['mean_ms']}ms "
                    f"xfer={ab_m['transfer_kbps']}KB/s fail={ab_m['failed']} | "
                    f"dHit={dhit} dMiss={dmiss} ({dhit_rate:.3f}%) "
                    f"dRefill={drefill} dSpill={dspill} dFault={dfault}",
                    flush=True,
                )

            # Stop nginx cleanly so atexit flushes /tmp/nginx_seg_stats.txt
            # (sleep on host side since LoomOS has disable_timer_intr)
            con.cmd("if [ -f /tmp/nginx.pid ]; then kill $(cat /tmp/nginx.pid); fi")
            time.sleep(1.0)
            stop_out = con.cmd("if [ -f /tmp/nginx_seg_stats.txt ]; then cat /tmp/nginx_seg_stats.txt; fi; /usr/local/nginx/seg_stat; if [ -f /tmp/nginx_error.log ]; then tail -n 10 /tmp/nginx_error.log; fi")
            sim_log.write(stop_out)
            sim_log.flush()
            print("  [mode summary]\n" + stop_out.strip(), flush=True)

            sw_stats = {}
            hw_total = {}
            for line in stop_out.splitlines():
                if line.startswith("mode="):
                    sw_stats = parse_kv_line(line)
                elif line.startswith("hw_hit="):
                    hw_total = parse_kv_line(line)

            mode_res["sw_stats"] = sw_stats
            mode_res["hw_total"] = hw_total
            results["modes"][str(mode)] = mode_res

        OUT_JSON.write_text(json.dumps(results, indent=2))
        print(f"\n[done] Saved full JSON results to {OUT_JSON}", flush=True)

    finally:
        print("[cleanup] Terminating FPGA simulator and switch0...", flush=True)
        for proc in (sim_proc, sw_proc):
            if proc is not None and proc.poll() is None:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                except Exception:
                    pass
        time.sleep(1.0)
        sh("sudo pkill -9 -f 'FireSim-xilinx_vcu118|switch0' 2>/dev/null || true")
        sh("sudo rm -f /dev/shm/port_nts* /dev/shm/port_stn* /dev/shm/port_stats* /dev/shm/port_s2c* /dev/shm/port_c2s*")
        if master_fd is not None:
            try:
                os.close(master_fd)
            except OSError:
                pass
        sw_log.close()
        sim_log.close()
        print("[cleanup] Done.", flush=True)


if __name__ == "__main__":
    main()
