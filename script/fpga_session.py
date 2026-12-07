#!/usr/bin/env python3
"""
Persistent LoomOS FPGA Session Manager (fpga_session.py)

Keeps LoomOS booted on VCU118 + switch0 + host HTTP file server (port 18080)
alive across multiple experiments so newly cross-compiled host binaries can be
downloaded and run inside the live guest via `download_from_host.sh` in <1s
without re-flashing the FPGA bitstream or rebooting LoomOS.

Usage:
  fpga_session.py start [--bitstream /path/to/firesim.bit | --no-flash]
  fpga_session.py status
  fpga_session.py cmd "<guest shell command>" [--timeout 60]
  fpga_session.py push <host_src_path> <guest_dst_path>
  fpga_session.py stop
"""

import argparse
import json
import os
import pty
import re
import select
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

RUN_DIR = Path("/home/qxh/FIRESIM_RUNS_DIR/sim_slot_0")
SW_DIR = Path("/home/qxh/FIRESIM_RUNS_DIR/switch_slot_0")
KERNEL_BIN = Path("/home/qxh/Atropos/chipyard/software/firemarshal/images/firechip/threadlet/threadlet-bin")
TARGET_BIN = RUN_DIR / "threadlet0-threadlet-bin"
SOCK_PATH = Path("/tmp/atropos_fpga_session.sock")
PID_PATH = Path("/tmp/atropos_fpga_session.pid")
LOG_PATH = Path("/tmp/atropos_fpga_session.log")
HTTP_PORT = 18080


def sh(cmd, timeout=60):
    return subprocess.run(cmd, shell=True, text=True, capture_output=True, timeout=timeout)


class FpgaConsole:
    def __init__(self, master_fd):
        self.fd = master_fd

    def drain(self, timeout=0.2):
        end = time.time() + timeout
        out = []
        while time.time() < end:
            r, _, _ = select.select([self.fd], [], [], max(0.03, end - time.time()))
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

    def wait_for(self, pattern, timeout=90):
        end = time.time() + timeout
        acc = ""
        while time.time() < end:
            r, _, _ = select.select([self.fd], [], [], 0.2)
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
        raise TimeoutError(f"Timeout waiting for {pattern!r}. Tail:\n{acc[-600:]}")

    def cmd(self, command, timeout=60):
        self.drain(0.1)
        nonce = int(time.time() * 1000) % 1000000
        s_mark = f"__FPGA_S_{nonce}__"
        e_mark = f"__FPGA_E_{nonce}__"
        # Split marker literals in the echoed command so they never match their own echo
        s_echo = f'"__FPGA_S_""{nonce}__"'
        e_echo = f'"__FPGA_E_""{nonce}__"'
        stripped = command.strip()
        sep = " " if stripped.endswith("&") else "; "
        payload = f"echo {s_echo}; {stripped}{sep}echo {e_echo}:$?\n"
        data = payload.encode("utf-8")
        for i in range(0, len(data), 48):
            os.write(self.fd, data[i:i + 48])
            time.sleep(0.015)
        pat = rf"{re.escape(e_mark)}:(\d+)"
        out = self.wait_for(pat, timeout=timeout)
        tail = self.drain(0.15)
        full = (out + tail).replace("\r\n", "\n").replace("\r", "")
        m_end = re.search(pat, full)
        rc = int(m_end.group(1)) if m_end else 0
        body = full[:m_end.start()] if m_end else full
        s_idx = body.find(s_mark + "\n")
        if s_idx >= 0:
            body = body[s_idx + len(s_mark) + 1:]
        return body, rc


def run_daemon(bitstream: str, no_flash: bool):
    logf = open(LOG_PATH, "w")

    def log(msg):
        logf.write(msg + "\n")
        logf.flush()

    sh("sudo pkill -9 -x FireSim-xilinx_vcu118 2>/dev/null || true")
    sh("sudo pkill -9 -x switch0 2>/dev/null || true")
    sh("sudo rm -f /dev/shm/port_nts* /dev/shm/port_stn* /dev/shm/port_stats* /dev/shm/port_s2c* /dev/shm/port_c2s*")
    sh("sudo ip neigh flush dev tap0 2>/dev/null || true")
    time.sleep(0.3)

    shutil.copy2(KERNEL_BIN, TARGET_BIN)
    log(f"[daemon] staged {KERNEL_BIN} -> {TARGET_BIN}")

    if not no_flash:
        bit_path = Path(bitstream) if bitstream else (RUN_DIR / "xilinx_vcu118" / "firesim.bit")
        log(f"[daemon] flashing VCU118 with {bit_path}...")
        sh("sudo rmmod xdma 2>/dev/null || true")
        sh("sudo /usr/local/bin/firesim-load-xvsec-module 2>/dev/null || true")
        r = sh(f"sudo /usr/local/bin/firesim-xvsecctl-flash-fpga 0x01 0x00 0x1 {bit_path}", timeout=60)
        if r.returncode != 0:
            log(f"[daemon] flash failed: {r.stderr}")
            sys.exit(1)
        sh("sudo modprobe xdma poll_mode=1 && sudo chmod 666 /dev/xdma*")
        if not Path("/dev/xdma0_h2c_0").exists():
            sh("echo 1 | sudo tee /sys/bus/pci/devices/0000:01:00.0/remove >/dev/null && sleep 0.5 && echo 1 | sudo tee /sys/bus/pci/rescan >/dev/null && sleep 0.5 && sudo rmmod xdma 2>/dev/null; sudo modprobe xdma poll_mode=1 && sudo chmod 666 /dev/xdma*")
        sh("sudo /usr/local/bin/firesim-change-pcie-perms 0000:01:00.0 2>/dev/null || true")
        sh("sudo chmod 666 /dev/xdma* 2>/dev/null || true")
        log("[daemon] xdma ready")

    http_log = open("/tmp/atropos_fpga_http.log", "w")
    sw_log = open("/tmp/atropos_fpga_switch.log", "w")
    tap_check = sh("ip -4 addr show dev tap0 2>/dev/null | grep -q '172\\.16\\.0\\.1/'")
    http_bind = "172.16.0.1" if tap_check.returncode == 0 else "0.0.0.0"
    http_proc = subprocess.Popen(
        ["python3", "-m", "http.server", str(HTTP_PORT), "--bind", http_bind, "--directory", "/"],
        stdout=http_log,
        stderr=subprocess.STDOUT,
        preexec_fn=os.setsid,
    )
    log(f"[daemon] HTTP file server listening on {http_bind}:{HTTP_PORT}")
    sw_proc = subprocess.Popen(
        ["sudo", "./switch0", "6405", "10", "200"],
        cwd=str(SW_DIR),
        stdout=sw_log,
        stderr=subprocess.STDOUT,
        preexec_fn=os.setsid,
    )
    time.sleep(1.2)

    master_fd, slave_fd = pty.openpty()
    sim_cmd = [
        "sudo", "./FireSim-xilinx_vcu118", "+permissive",
        "+macaddr0=00:12:6D:00:00:02", "+blkdev0=threadlet0-threadlet.img",
        "+niclog0=niclog0", "+blkdev-log0=blkdev-log0", "+trace-select=1",
        "+trace-start=0", "+trace-end=-1", "+trace-output-format=0",
        "+dwarf-file-name=threadlet0-threadlet-bin-dwarf", "+autocounter-readrate=0",
        "+autocounter-filename-base=AUTOCOUNTERFILE", "+print-start=0", "+print-end=-1",
        "+linklatency0=6405", "+netbw0=200",
        "+shmemportname0=0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "+domain=0x0000", "+bus=0x01", "+device=0x00", "+function=0x0", "+bar=0x0",
        "+pci-vendor=0x10ee", "+pci-device=0x903f", "+permissive-off",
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
    stop_flag = False

    def cleanup():
        for p in (sim_proc, sw_proc, http_proc):
            if p and p.poll() is None:
                try:
                    os.killpg(os.getpgid(p.pid), signal.SIGTERM)
                except Exception:
                    pass
        time.sleep(0.6)
        sh("sudo pkill -9 -x FireSim-xilinx_vcu118 2>/dev/null || true")
        sh("sudo pkill -9 -x switch0 2>/dev/null || true")
        sh("sudo rm -f /dev/shm/port_nts* /dev/shm/port_stn* /dev/shm/port_stats* /dev/shm/port_s2c* /dev/shm/port_c2s*")
        if SOCK_PATH.exists():
            SOCK_PATH.unlink()
        if PID_PATH.exists():
            PID_PATH.unlink()
        try:
            os.close(master_fd)
        except OSError:
            pass
        log("[daemon] stopped cleanly")

    def on_sig(signum, frame):
        nonlocal stop_flag
        stop_flag = True

    signal.signal(signal.SIGTERM, on_sig)
    signal.signal(signal.SIGINT, on_sig)

    try:
        log("[daemon] waiting for LoomOS shell...")
        boot_out = con.wait_for(r"~ # ", timeout=90)
        log("[daemon] LoomOS shell ready!")
        log(boot_out[-400:])

        if SOCK_PATH.exists():
            SOCK_PATH.unlink()
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(SOCK_PATH))
        os.chmod(SOCK_PATH, 0o666)
        srv.listen(4)
        srv.settimeout(1.0)
        PID_PATH.write_text(str(os.getpid()))

        while not stop_flag and sim_proc.poll() is None:
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            try:
                raw = b""
                while not raw.endswith(b"\n"):
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    raw += chunk
                req = json.loads(raw.decode("utf-8"))
                action = req.get("action")
                if action == "status":
                    resp = {"ok": True, "pid": os.getpid(), "sim_alive": sim_proc.poll() is None, "http_port": HTTP_PORT}
                elif action == "stop":
                    resp = {"ok": True}
                    stop_flag = True
                elif action == "cmd":
                    out, rc = con.cmd(req["cmd"], timeout=req.get("timeout", 60))
                    resp = {"ok": True, "output": out, "returncode": rc}
                else:
                    resp = {"ok": False, "error": f"unknown action {action}"}
                conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
            except Exception as e:
                try:
                    conn.sendall((json.dumps({"ok": False, "error": str(e)}) + "\n").encode("utf-8"))
                except Exception:
                    pass
            finally:
                conn.close()
        srv.close()
    finally:
        cleanup()


def rpc(payload, timeout=90):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect(str(SOCK_PATH))
    s.sendall((json.dumps(payload) + "\n").encode("utf-8"))
    raw = b""
    while not raw.endswith(b"\n"):
        chunk = s.recv(65536)
        if not chunk:
            break
        raw += chunk
    s.close()
    return json.loads(raw.decode("utf-8"))


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="sub", required=True)
    p_start = sub.add_parser("start")
    p_start.add_argument("--bitstream", default="")
    p_start.add_argument("--no-flash", action="store_true")
    p_start.add_argument("--daemon-internal", action="store_true")

    sub.add_parser("status")
    sub.add_parser("stop")

    p_cmd = sub.add_parser("cmd")
    p_cmd.add_argument("command")
    p_cmd.add_argument("--timeout", type=int, default=60)

    p_push = sub.add_parser("push")
    p_push.add_argument("src")
    p_push.add_argument("dst")
    p_push.add_argument("--timeout", type=int, default=60)

    args = ap.parse_args()

    if args.sub == "start":
        if args.daemon_internal:
            run_daemon(args.bitstream, args.no_flash)
            return
        if SOCK_PATH.exists():
            try:
                st = rpc({"action": "status"}, timeout=3)
                if st.get("ok") and st.get("sim_alive"):
                    print(f"[fpga_session] Already running: {st}")
                    return
            except Exception:
                pass
        cmd = [sys.executable, str(Path(__file__).resolve()), "start", "--daemon-internal"]
        if args.bitstream:
            cmd += ["--bitstream", args.bitstream]
        if args.no_flash:
            cmd += ["--no-flash"]
        subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        print("[fpga_session] Starting persistent LoomOS FPGA session (waiting for shell)...", flush=True)
        for _ in range(100):
            time.sleep(1.0)
            if SOCK_PATH.exists():
                try:
                    st = rpc({"action": "status"}, timeout=3)
                    if st.get("ok"):
                        print(f"[fpga_session] READY! {st}")
                        return
                except Exception:
                    pass
        print(f"[fpga_session] Failed to start. Check {LOG_PATH}")
        sys.exit(1)

    elif args.sub == "status":
        if not SOCK_PATH.exists():
            print("[fpga_session] NOT running")
            sys.exit(1)
        print(json.dumps(rpc({"action": "status"}, timeout=5)))

    elif args.sub == "stop":
        if SOCK_PATH.exists():
            try:
                rpc({"action": "stop"}, timeout=5)
            except Exception:
                pass
        time.sleep(1.0)
        sh("sudo pkill -9 -x FireSim-xilinx_vcu118 2>/dev/null || true")
        sh("sudo pkill -9 -x switch0 2>/dev/null || true")
        print("[fpga_session] Stopped.")

    elif args.sub == "cmd":
        res = rpc({"action": "cmd", "cmd": args.command, "timeout": args.timeout}, timeout=args.timeout + 10)
        if not res.get("ok"):
            print(f"[fpga_session] ERROR: {res.get('error')}", file=sys.stderr)
            sys.exit(1)
        sys.stdout.write(res["output"])
        sys.exit(res.get("returncode", 0))

    elif args.sub == "push":
        src_abs = str(Path(args.src).resolve())
        c = f"sh /bin/download_from_host.sh {src_abs} {args.dst}"
        res = rpc({"action": "cmd", "cmd": c, "timeout": args.timeout}, timeout=args.timeout + 10)
        if not res.get("ok"):
            print(f"[fpga_session] ERROR: {res.get('error')}", file=sys.stderr)
            sys.exit(1)
        sys.stdout.write(res["output"])
        sys.exit(res.get("returncode", 0))


if __name__ == "__main__":
    main()
