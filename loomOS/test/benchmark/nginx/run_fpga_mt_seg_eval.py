#!/usr/bin/env python3
"""
Live AtroposV2 VCU118 FPGA Evaluation — Multi-Threaded Nginx Workers with
Hardware Segment-Based Isolation (ngx_master_process_cycle + 3 workers):
  EXP 1: Live Cross-Worker & Worker->Master Hardware Isolation Security Test
         (ERIM_MT_MODE=2 ERIM_MT_SECTEST=1)
  EXP 2: 3-Way Master + 3-Worker Nginx HTTPS Benchmark (0..128 KB, ab -k -c 6 -n 30):
           MODE 0: Standard fork() Multi-Process Workers (3 processes, separate Sv48 PTs)
           MODE 1: pthread Multi-Thread Workers (3 threads + private arenas, no HW isolation)
           MODE 2: pthread Multi-Thread Workers + Atropos Hardware Segment-Based Isolation
"""

import json
import os
import pty
import re
import select
import shutil
import signal
import subprocess
import time
from pathlib import Path

RUN_DIR = Path("/home/qxh/FIRESIM_RUNS_DIR/sim_slot_0")
SW_DIR = Path("/home/qxh/FIRESIM_RUNS_DIR/switch_slot_0")
KERNEL_BIN = Path("/home/qxh/Atropos/chipyard/software/firemarshal/images/firechip/threadlet/threadlet-bin")
TARGET_BIN = RUN_DIR / "threadlet0-threadlet-bin"
V2_TAR = Path("/home/qxh/Atropos/chipyard/sims/firesim/deploy/results-build/2026-12-04--13-32-54-AtroposV2/cl_xilinx_vcu118-firesim-FireSim-FireSimAtroposV2Config-BaseXilinxVCU118Config/firesim.tar.gz")
OUT_JSON = Path("/home/qxh/Atropos/loomOS/test/benchmark/nginx/fpga_mt_seg_eval_results.json")

SIZES = [0, 1, 4, 16, 64, 128]
AB_CONC = 6
AB_REQS = 24
MODES = [
    (1, "pthread Multi-Thread Workers (3 threads, No Isolation)"),
    (2, "pthread Multi-Thread Workers + Atropos Segment Isolation (3 threads)"),
    (0, "fork() Multi-Process Workers (3 procs)"),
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
            try:
                d[k] = float(v)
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
                    if re.search(pattern, acc):
                        return acc
                except OSError:
                    break
        raise TimeoutError(f"Timeout waiting for {pattern!r}. Tail:\n{acc[-800:]}")

    def cmd(self, command, timeout=30):
        self.drain(0.15)
        data = (command + "\n").encode("utf-8")
        for i in range(0, len(data), 32):
            os.write(self.fd, data[i:i + 32])
            time.sleep(0.02)
        out = self.wait_for(r"~ # ", timeout=timeout)
        lines = out.splitlines()
        if lines and command.strip()[:20] in lines[0]:
            lines = lines[1:]
        if lines and "~ # " in lines[-1]:
            lines = lines[:-1]
        return "\n".join(lines) + "\n"


def main():
    assert KERNEL_BIN.exists(), f"Missing {KERNEL_BIN}"
    assert V2_TAR.exists(), f"Missing {V2_TAR}"
    assert (RUN_DIR / "FireSim-xilinx_vcu118").exists(), "Missing FireSim-xilinx_vcu118"
    assert (SW_DIR / "switch0").exists(), "Missing switch0"

    # 1. Clean up any leftover FireSim / switch0 processes
    sh("sudo pkill -9 -f 'FireSim-xilinx_vcu118|switch0|firesim runworkload' 2>/dev/null || true")
    sh("screen -wipe 2>/dev/null || true")
    sh("sudo rm -f /dev/shm/port_nts* /dev/shm/port_stn* /dev/shm/port_stats* /dev/shm/port_s2c* /dev/shm/port_c2s*")
    time.sleep(0.5)

    # 2. Extract AtroposV2 bitstream into RUN_DIR/xilinx_vcu118/ and flash VCU118
    print(f"[fpga] Staging AtroposV2 bitstream from {V2_TAR}...", flush=True)
    sh(f"tar -xzf {V2_TAR} -C {RUN_DIR}", check=True, timeout=60)
    bit_path = RUN_DIR / "xilinx_vcu118" / "firesim.bit"
    assert bit_path.exists(), f"Missing extracted bitstream {bit_path}"

    shutil.copy2(KERNEL_BIN, TARGET_BIN)
    print(f"[setup] Copied {KERNEL_BIN} -> {TARGET_BIN}", flush=True)

    print(f"[fpga] Flashing VCU118 FPGA with AtroposV2 {bit_path}...", flush=True)
    sh("sudo ip neigh flush dev tap0 2>/dev/null || true")
    sh("sudo rmmod xdma 2>/dev/null || true")
    sh("sudo /usr/local/bin/firesim-load-xvsec-module 2>/dev/null || true")
    r_flash = sh(f"sudo /usr/local/bin/firesim-xvsecctl-flash-fpga 0x01 0x00 0x1 {bit_path}", timeout=60)
    if r_flash.returncode != 0:
        raise RuntimeError(f"FPGA flash failed:\n{r_flash.stdout}\n{r_flash.stderr}")
    r_xdma = sh("sudo modprobe xdma poll_mode=1 && sudo chmod 666 /dev/xdma*", timeout=30)
    if r_xdma.returncode != 0 or not Path("/dev/xdma0_h2c_0").exists():
        sh("echo 1 | sudo tee /sys/bus/pci/devices/0000:01:00.0/remove >/dev/null && sleep 0.5 && echo 1 | sudo tee /sys/bus/pci/rescan >/dev/null && sleep 0.5 && sudo rmmod xdma 2>/dev/null; sudo modprobe xdma poll_mode=1 && sudo chmod 666 /dev/xdma*")
    sh("sudo /usr/local/bin/firesim-change-pcie-perms 0000:01:00.0 2>/dev/null || true")
    sh("sudo chmod 666 /dev/xdma* 2>/dev/null || true")
    assert Path("/dev/xdma0_h2c_0").exists(), "xdma device missing after flash!"
    print("[fpga] AtroposV2 VCU118 flashed & xdma ready!", flush=True)

    sw_log = open("/tmp/fpga_mt_switch.log", "w")
    sim_log = open("/tmp/fpga_mt_uart.log", "w")
    sw_proc = None
    sim_proc = None
    master_fd = None

    results = {"sectest": {}, "modes": {}}

    try:
        # Start switch0
        sw_proc = subprocess.Popen(
            ["sudo", "./switch0", "6405", "10", "200"],
            cwd=str(SW_DIR),
            stdout=sw_log,
            stderr=subprocess.STDOUT,
            preexec_fn=os.setsid,
        )
        time.sleep(1.5)
        assert sw_proc.poll() is None, "switch0 exited prematurely!"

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
        print("[boot] Waiting for LoomOS shell on AtroposV2 FPGA...", flush=True)
        boot_out = con.wait_for(r"~ # ", timeout=90)
        sim_log.write(boot_out)
        sim_log.flush()
        time.sleep(0.5)
        con.drain(0.5)
        print("[boot] LoomOS shell ready!", flush=True)

        # =====================================================================
        # EXP 1: Live Cross-Worker & Worker->Master Hardware Isolation Test
        # =====================================================================
        print("\n=== [EXP 1] Running Cross-Worker Hardware Isolation Self-Test ===", flush=True)
        con.cmd("rm -f /tmp/nginx.pid /tmp/nginx_mt_sectest.txt /tmp/nginx_error.log; echo 0 > /tmp/erim_seg_mode; echo 2 > /tmp/erim_mt_mode; echo 1 > /tmp/erim_mt_sectest; /usr/local/nginx/seg_stat reset")
        sec_out = con.cmd(
            "ERIM_SEG_MODE=0 ERIM_MT_MODE=2 ERIM_MT_SECTEST=1 "
            "/usr/local/nginx/sbin/nginx -p /usr/local/nginx -c /usr/local/nginx/conf/nginx_mt.conf",
            timeout=45,
        )
        sec_file = con.cmd("if [ -f /tmp/nginx_mt_sectest.txt ]; then cat /tmp/nginx_mt_sectest.txt; fi")
        sim_log.write(sec_out + sec_file)
        sim_log.flush()
        print(sec_out.strip(), flush=True)
        if sec_file.strip():
            print(sec_file.strip(), flush=True)
        results["sectest"] = {
            "passed": "ALL 5/5 PASSED" in (sec_out + sec_file),
            "output": sec_out + "\n" + sec_file,
        }
        assert results["sectest"]["passed"], "Cross-worker hardware isolation self-test FAILED!"

        # =====================================================================
        # EXP 2: 3-Way Master + 3-Worker Nginx HTTPS Benchmark
        # =====================================================================
        for mode, label in MODES:
            print(f"\n=== [EXP 2] Mode {mode}: {label} ===", flush=True)
            con.cmd("if [ -f /tmp/nginx.pid ]; then kill $(cat /tmp/nginx.pid); fi")
            time.sleep(1.2)
            con.cmd("if [ -f /tmp/nginx.pid ]; then kill -9 $(cat /tmp/nginx.pid); fi")
            time.sleep(0.5)
            con.cmd(
                f"rm -f /tmp/nginx.pid /tmp/nginx_mt_spawn.txt /tmp/nginx_mt_stats.txt "
                f"/tmp/nginx_error.log /tmp/nginx_stdout.log; "
                f"echo 0 > /tmp/erim_seg_mode; echo 0 > /tmp/erim_mt_sectest; "
                f"echo {mode} > /tmp/erim_mt_mode; /usr/local/nginx/seg_stat reset"
            )
            time.sleep(0.3)

            start_out = con.cmd(
                f"ERIM_SEG_MODE=0 ERIM_MT_SECTEST=0 ERIM_MT_MODE={mode} "
                f"/usr/local/nginx/sbin/nginx -p /usr/local/nginx -c /usr/local/nginx/conf/nginx_mt.conf "
                f">/tmp/nginx_stdout.log 2>&1 &"
            )
            sim_log.write(start_out)
            time.sleep(2.0)

            # Warmup curl (verifies HTTPS 200 OK)
            warm_ok = False
            for _ in range(12):
                c = sh("curl -sk --noproxy '*' --max-time 8 https://172.16.0.2:8443/0kb.bin -o /dev/null -w '%{http_code}'")
                if c.returncode == 0 and c.stdout.strip() == "200":
                    warm_ok = True
                    break
                time.sleep(1.0)
            if not warm_ok:
                err_out = con.cmd("cat /tmp/nginx_stdout.log; cat /tmp/nginx_error.log; /usr/local/nginx/seg_stat")
                print(f"[ERROR] Mode {mode} warmup failed!\n{err_out}", flush=True)
                results["modes"][str(mode)] = {"label": label, "error": "warmup_failed", "logs": err_out}
                continue

            spawn_line = con.cmd("if [ -f /tmp/nginx_mt_spawn.txt ]; then cat /tmp/nginx_mt_spawn.txt; fi").strip()
            spawn_info = parse_kv_line(spawn_line)
            if spawn_info.get("mode") != mode:
                dbg = con.cmd("cat /tmp/nginx_stdout.log; cat /tmp/nginx_error.log; ps")
                print(f"[DEBUG] Mode {mode} spawn mismatch! spawn={spawn_info}\n{dbg}", flush=True)
                raise AssertionError(f"Mode {mode} failed to start cleanly! spawn={spawn_info}")
            warm_hw = parse_kv_line(con.cmd("/usr/local/nginx/seg_stat"))
            print(f"  [spawn] {spawn_info}", flush=True)
            print(f"  [warmup hw] {warm_hw}", flush=True)

            mode_res = {"label": label, "spawn": spawn_info, "sizes": {}}
            prev_hw = warm_hw

            for sz in SIZES:
                url = f"https://172.16.0.2:8443/{sz}kb.bin"
                ab_cmd = (
                    f"ab -k -c {AB_CONC} -n {AB_REQS} "
                    f"-f TLS1.2 -Z ECDHE-RSA-AES128-GCM-SHA256 {url}"
                )
                ab_p = sh(ab_cmd, timeout=180)
                ab_m = parse_ab(ab_p.stdout)

                st_out = con.cmd("/usr/local/nginx/seg_stat")
                sim_log.write(st_out)
                cur_hw = parse_kv_line(st_out)

                dhit = cur_hw.get("hw_hit", 0) - prev_hw.get("hw_hit", 0)
                dmiss = cur_hw.get("hw_miss", 0) - prev_hw.get("hw_miss", 0)
                dflt = cur_hw.get("hw_fault", 0) - prev_hw.get("hw_fault", 0)
                dctx = cur_hw.get("seg_ctx_switches", 0) - prev_hw.get("seg_ctx_switches", 0)
                dtot = dhit + dmiss
                dhr = (100.0 * dhit / dtot) if dtot > 0 else 100.0
                prev_hw = cur_hw

                mode_res["sizes"][str(sz)] = {
                    "ab": ab_m,
                    "delta_hw": {
                        "hit": dhit,
                        "miss": dmiss,
                        "hit_rate": round(dhr, 4),
                        "fault": dflt,
                        "seg_ctx_switches": dctx,
                    },
                }
                print(
                    f"  [{sz:3d}KB] rps={ab_m['rps']} mean={ab_m['mean_ms']}ms "
                    f"xfer={ab_m['transfer_kbps']}KB/s fail={ab_m['failed']} | "
                    f"dHit={dhit} dMiss={dmiss} ({dhr:.2f}%) dCtxSw={dctx} dFlt={dflt}",
                    flush=True,
                )

            # Stop nginx cleanly so master dumps /tmp/nginx_mt_stats.txt
            con.cmd("if [ -f /tmp/nginx.pid ]; then kill $(cat /tmp/nginx.pid); fi")
            time.sleep(1.5)
            con.cmd("if [ -f /tmp/nginx.pid ]; then kill -9 $(cat /tmp/nginx.pid); fi")
            time.sleep(0.3)
            stop_out = con.cmd(
                "if [ -f /tmp/nginx_mt_stats.txt ]; then cat /tmp/nginx_mt_stats.txt; fi; "
                "/usr/local/nginx/seg_stat; "
                "if [ -f /tmp/nginx_error.log ]; then tail -n 5 /tmp/nginx_error.log; fi"
            )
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
