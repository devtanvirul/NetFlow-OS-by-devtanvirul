"""Source-derived Cudy NETWORK fixture only; never actual device configuration.

OpenWrt v25.12.6 source 64900e756efa667774214f9c6b17c113222e01f7:
filogic 02_network fallback and config_generate, plus Cudy DTS port labels.
This lab does not claim stock wireless/DHCP, MAC, IPv6 or hardware qualification.
"""
import os
from pathlib import Path
import sys
import tempfile

from private_uci_stage import extract, run, stage

# Constructed, canonical lab bytes, not captured stock configuration.
KEEP = """config interface 'loopback'
 option device 'lo'
 option proto 'static'
 list ipaddr '127.0.0.1/8'
config globals 'globals'
 option dhcp_default_duid 'auto'
 option ula_prefix 'auto'
"""
STOCK = KEEP + """config device
 option name 'br-lan'
 option type 'bridge'
 list ports 'lan1'
 list ports 'lan2'
 list ports 'lan3'
 list ports 'lan4'
config interface 'lan'
 option device 'br-lan'
 option proto 'static'
 list ipaddr '192.168.1.1/24'
 option ip6assign '60'
config interface 'wan'
 option device 'wan'
 option proto 'dhcp'
config interface 'wan6'
 option device 'wan'
 option proto 'dhcpv6'
"""

def normalize_fixture(data):
    # Deliberately refuse everything except this trusted lab-owned byte sequence.
    # Not a general-purpose import, sanitizer, or actual-device migration.
    if data != STOCK.encode():
        raise ValueError("unrecognized private Cudy network fixture")
    return KEEP.encode()

def negative_cases():
    for bad in (b"", STOCK.encode() + b"config interface 'unexpected'\n",
                STOCK.replace("lan4", "wan").encode(),
                STOCK.replace("dhcpv6", "static").encode(),
                STOCK.replace("192.168.1.1", "192.168.8.1").encode()):
        try:
            normalize_fixture(bad)
        except ValueError:
            pass
        else:
            raise RuntimeError("modified baseline accepted")
    print("PASS: five unrecognized network fixture variants refused", flush=True)

def cli(root, *args):
    return run(["chroot", str(root), "/sbin/uci", "-c", "/stage/config",
                "-t", "/stage/delta", *args]).decode().rstrip("\n")

def prepare(root, config, delta):
    path = config / "network"
    path.write_bytes(STOCK.encode())
    path.chmod(0o600)
    before = path.read_bytes()
    candidate = normalize_fixture(before)
    for key, value in {
        "network.@device[0].name": "br-lan",
        "network.@device[0].ports": "lan1 lan2 lan3 lan4",
        "network.lan.ipaddr": "192.168.1.1/24",
        "network.wan.proto": "dhcp",
        "network.wan6.proto": "dhcpv6",
    }.items():
        if cli(root, "get", key) != value:
            raise RuntimeError("source-derived fixture mismatch: " + key)
    if path.read_bytes() != before or list(delta.iterdir()):
        raise RuntimeError("unexpected mutation during baseline validation")
    # Private disposable path only. No existing router config is imported.
    path.write_bytes(candidate)
    if path.read_bytes() != KEEP.encode():
        raise RuntimeError("private baseline preparation mismatch")
    return {"globals"}

def main():
    if len(sys.argv) != 3 or os.geteuid() != 0:
        raise SystemExit("CI only: disposable root, pinned x86 UCI and lab renderer")
    archive, renderer = (Path(p).resolve() for p in sys.argv[1:])
    negative_cases()
    with tempfile.TemporaryDirectory(prefix="nf-cudy-defaults-") as tmp:
        work = Path(tmp)
        root = work / "root"
        extract(archive, work, root)
        for mode in ("dhcp", "pppoe", "wisp"):
            for guest in (0, 1):
                stage(root, renderer, mode, guest, prepare_network=prepare)
                for key, value in {
                    "network.loopback.ipaddr": "127.0.0.1/8",
                    "network.globals.dhcp_default_duid": "auto",
                    "network.globals.ula_prefix": "auto",
                }.items():
                    if cli(root, "get", key) != value:
                        raise RuntimeError("preserved default mismatch: " + key)
                if "br-lan" not in cli(root, "get", "network.nf_landev.name"):
                    raise RuntimeError("missing personal bridge")
        print("PASS: six source-derived private network plans; globals retained, no stale stock bridge or WAN6", flush=True)

if __name__ == "__main__":
    main()
