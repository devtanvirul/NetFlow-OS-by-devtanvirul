"""CI-only real DHCP traffic across disposable network namespaces.
Uses lab lease hook, not OpenWrt netifd or a production network coordinator.
"""
import ctypes
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from uplink_observation import DEV, IP, CLEAR, CONFLICT, INVALID, ip, observe, native_probe

HOOK = """#!/bin/sh
set -eu
case "$1" in
  deconfig) exit 0 ;;
  bound)
    [ "$interface" = nf-uplink ]
    [ "$ip" = "$NF_EXPECT_IP" ]
    [ "$subnet" = 255.255.255.0 ]
    [ "$router" = "$NF_EXPECT_GATEWAY" ]
    /usr/sbin/ip -4 address add "$ip/24" dev "$interface"
    /usr/sbin/ip -4 route add default via "$router" dev "$interface"
    printf '%s\n' bound > "$NF_MARKER"
    ;;
  *) exit 1 ;;
esac
"""

def stop(proc):
    if proc is not None:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)

def case(probe, name, prefix, guest, want):
    gateway, lease = prefix + ".1", prefix + ".20"
    with tempfile.TemporaryDirectory(prefix="nf-dhcp-lab-") as tmp:
        root = Path(tmp)
        hook, marker = root / "lease-hook", root / "bound"
        hook.write_text(HOOK)
        hook.chmod(0o700)
        child = daemon = None
        created = False
        try:
            child = subprocess.Popen(["unshare", "--net", "--", "sleep", "90"])
            for _ in range(100):
                if child.poll() is not None:
                    raise RuntimeError("server namespace failed")
                if os.stat(f"/proc/{child.pid}/ns/net").st_ino != os.stat("/proc/self/ns/net").st_ino:
                    break
                time.sleep(0.02)
            else:
                raise RuntimeError("server namespace not isolated")
            ns = ["nsenter", "--target", str(child.pid), "--net", "--"]
            def server_ip(*args):
                subprocess.run([*ns, IP, *args], check=True, timeout=10)
            ip("link", "add", DEV, "type", "veth", "peer", "name", "nf-server")
            created = True
            ip("link", "set", "nf-server", "netns", str(child.pid))
            server_ip("link", "set", "nf-server", "up")
            server_ip("address", "add", gateway + "/24", "dev", "nf-server")
            ip("link", "set", DEV, "up")
            daemon = subprocess.Popen([*ns, shutil.which("dnsmasq"),
                "--no-daemon", "--conf-file=/dev/null", "--port=0",
                "--no-resolv", "--no-hosts", "--interface=nf-server", "--bind-interfaces",
                "--user=root", "--dhcp-authoritative",
                f"--dhcp-range={lease},{lease},255.255.255.0,1h",
                f"--dhcp-option=3,{gateway}", f"--dhcp-leasefile={root / 'leases'}",
                f"--pid-file={root / 'dnsmasq.pid'}"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(0.3)
            if daemon.poll() is not None:
                raise RuntimeError("isolated DHCP daemon failed to start")
            if probe(guest) != INVALID:
                raise RuntimeError("unleased interface accepted")
            env = dict(os.environ, NF_EXPECT_IP=lease, NF_EXPECT_GATEWAY=gateway,
                       NF_MARKER=str(marker))
            subprocess.run([shutil.which("udhcpc"), "-i", DEV, "-s", str(hook),
                            "-f", "-q", "-n", "-t", "4", "-T", "2"],
                           env=env, check=True, timeout=20)
            if not marker.is_file() or marker.read_text().strip() != "bound":
                raise RuntimeError("DHCP bound hook absent")
            if probe(guest) != want:
                raise RuntimeError("unexpected leased subnet result: " + name)
            if daemon.poll() is not None:
                raise RuntimeError("DHCP daemon exited")
            print("PASS: real DHCP lease and kernel observation: " + name, flush=True)
        finally:
            stop(daemon)
            if created:
                ip("link", "delete", DEV)
            stop(child)
        if {d["ifname"] for d in json.loads(ip("-j", "link", "show"))} != {"lo"}:
            raise RuntimeError("fixture interface escaped")
        if json.loads(ip("-j", "-4", "route", "show", "table", "main")):
            raise RuntimeError("fixture routes escaped")

def main():
    if (len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "--native")) or os.geteuid() != 0 or os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino:
        raise SystemExit("CI only: separate empty network namespace required")
    if {d["ifname"] for d in json.loads(ip("-j", "link", "show"))} != {"lo"}:
        raise SystemExit("namespace not empty")
    if json.loads(ip("-j", "-4", "route", "show", "table", "main")):
        raise SystemExit("namespace routes not empty")
    if not shutil.which("dnsmasq") or not shutil.which("udhcpc"):
        raise SystemExit("missing isolated lab DHCP tools")
    check = ctypes.CDLL(str(Path(sys.argv[1]).resolve())).nf_config_check_uplink_ipv4
    check.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
    check.restype = ctypes.c_int
    probe = native_probe(sys.argv[1]) if len(sys.argv) == 3 else lambda guest: observe(check, guest)
    for name, prefix, guest, want in (
        ("clear", "198.51.100", 0, CLEAR),
        ("personal overlap", "192.168.1", 0, CONFLICT),
        ("subscriber overlap", "10.77.30", 0, CONFLICT),
        ("enabled guest overlap", "10.77.31", 1, CONFLICT),
        ("disabled guest clear", "10.77.31", 0, CLEAR),
    ):
        case(probe, name, prefix, guest, want)
    print("PASS: five isolated real DHCP lease cases, no external network", flush=True)

if __name__ == "__main__":
    main()
