"""Off-router actual UCI parsing in a disposable minimal chroot.
Synthetic clean baseline only; deliberately inert, never install or apply.
"""
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

SHA = "f8538784d0288b4133a99ac2a68443e4922ffde6343e80df56a5882364b9d499"
PACKAGES = ("network", "wireless", "dhcp")
BASELINE = {
    "network": "config interface 'loopback'\n option device 'lo'\n option proto 'static'\n option ipaddr '127.0.0.1'\n option netmask '255.0.0.0'\n",
    "wireless": "config wifi-device 'radio0'\n option disabled '1'\nconfig wifi-device 'radio1'\n option disabled '1'\n",
    "dhcp": "config dnsmasq 'nf_dns'\n option localservice '1'\n",
}

def run(args, data=None):
    proc = subprocess.run(args, input=data, capture_output=True, timeout=60)
    if proc.returncode or proc.stderr:
        raise RuntimeError("isolated command rejected: " + Path(args[0]).name)
    return proc.stdout

def debugfs(image, command):
    proc = subprocess.run(["debugfs", "-R", command, str(image)], capture_output=True, timeout=120)
    if proc.returncode:
        raise RuntimeError("read-only rootfs extraction failed")
    return proc.stdout

def extract(archive, work, root):
    if hashlib.sha256(archive.read_bytes()).hexdigest() != SHA:
        raise RuntimeError("stock image hash mismatch")
    raw, partition = work / "disk.raw", work / "root.raw"
    with gzip.open(archive, "rb") as source, raw.open("wb") as target:
        shutil.copyfileobj(source, target)
    layout = json.loads(run(["sfdisk", "--json", str(raw)]))["partitiontable"]
    parts = layout["partitions"]
    if layout.get("sectorsize",512) != 512 or len(parts) != 2:
        raise RuntimeError("unexpected image partition layout")
    start, size = (parts[1][key]*512 for key in ("start","size"))
    if start < (parts[0]["start"]+parts[0]["size"])*512 or not 0 < size <= 512*1024**2 or start+size > raw.stat().st_size:
        raise RuntimeError("invalid root extent")
    with raw.open("rb") as source, partition.open("wb") as target:
        source.seek(start)
        remaining = size
        while remaining:
            chunk = source.read(min(remaining,1024**2))
            if not chunk:
                raise RuntimeError("short root extent")
            target.write(chunk)
            remaining -= len(chunk)
    (root / "sbin").mkdir(parents=True)
    debugfs(partition, "rdump /lib " + str(root))
    debugfs(partition, "dump /sbin/uci " + str(root / "sbin/uci"))
    uci = root / "sbin/uci"
    if not uci.is_file() or uci.is_symlink() or uci.read_bytes()[:4] != b"\x7fELF":
        raise RuntimeError("stock UCI binary absent")
    uci.chmod(0o755)
    for name in ("etc/config", "tmp/.uci", "stage/config", "stage/delta"):
        (root / name).mkdir(parents=True, mode=0o700)
    # Canary deliberately distinct from the private staging files.
    for package in PACKAGES:
        (root / "etc/config" / package).write_text("config fixture 'untouched'\n")
    print("PASS: pinned OpenWrt UCI extracted without boot", flush=True)

def stage(root, renderer, mode, guest, prepare_network=None):
    config, delta = root / "stage/config", root / "stage/delta"
    for directory in (config, delta):
        shutil.rmtree(directory)
        directory.mkdir(mode=0o700)
    for package, content in BASELINE.items():
        p = config / package
        p.write_text(content)
        p.chmod(0o600)
    extra_network = set()
    if prepare_network is not None:
        extra_network = prepare_network(root, config, delta)
    plan = run([str(renderer), mode, str(guest)])
    if not 0 < len(plan) <= 16384:
        raise RuntimeError("unexpected rendered plan size")
    cli = ["chroot", str(root), "/sbin/uci", "-c", "/stage/config", "-t", "/stage/delta"]
    # Real UCI parser, no direct import of untrusted/user UCI.
    run(cli + ["batch"], plan)
    for package in PACKAGES:
        run(cli + ["commit", package])
        (config / package).chmod(0o600)
    # Drop the delta directory so all assertions read committed private files.
    shutil.rmtree(delta)
    delta.mkdir(mode=0o700)
    def get(key):
        return run(cli + ["get", key]).decode().rstrip("\n")
    expected = {
        "network.loopback.proto":"static", "network.nf_subdev.name":"br-subscriber",
        "network.nf_subdev.ports":"lan1 lan2", "network.nf_landev.ports":"lan3 lan4",
        "network.lan.device":"br-lan", "network.lan.ipaddr":"192.168.1.1",
        "network.subscriber.device":"br-subscriber", "network.subscriber.ipaddr":"10.77.30.1",
        "dhcp.lan.start":"100", "dhcp.lan.limit":"150",
        "dhcp.subscriber.start":"2", "dhcp.subscriber.limit":"253",
    }
    sections = {
        "network":{"loopback","nf_subdev","subscriber","nf_landev","lan"},
        "wireless":{"radio0","radio1","nf_personal0","nf_personal1","nf_portal0","nf_portal1"},
        "dhcp":{"nf_dns","lan","subscriber"},
    }
    sections["network"].update(extra_network)
    if mode == "wisp":
        sections["network"].add("wwan")
        sections["wireless"].add("nf_sta")
        expected.update({"network.wwan.proto":"dhcp","wireless.nf_sta.mode":"sta",
                         "wireless.nf_sta.network":"wwan","wireless.radio1.channel":"auto"})
    else:
        sections["network"].add("wan")
        expected["network.wan.proto"] = mode
        expected["network.wan.device"] = "wan"
    if mode == "pppoe":
        expected["network.wan.username"] = "fixture-isp"
        expected["network.wan.password"] = "fixture-isp-password"
    for radio in range(2):
        expected[f"wireless.radio{radio}.disabled"] = "1"
        expected[f"wireless.nf_personal{radio}.network"] = "lan"
        expected[f"wireless.nf_personal{radio}.encryption"] = "sae-mixed"
        expected[f"wireless.nf_portal{radio}.network"] = "subscriber"
        expected[f"wireless.nf_portal{radio}.encryption"] = "none"
        expected[f"wireless.nf_portal{radio}.isolate"] = "1"
    if guest:
        sections["network"].update(("nf_guestdev","guest"))
        sections["wireless"].update(("nf_guest0","nf_guest1"))
        sections["dhcp"].add("guest")
        expected.update({"network.guest.ipaddr":"10.77.31.1","dhcp.guest.start":"100",
                         "dhcp.guest.limit":"150","wireless.nf_guest0.network":"guest",
                         "wireless.nf_guest1.network":"guest"})
    for key, value in expected.items():
        if get(key) != value:
            raise RuntimeError("staged option mismatch: " + key)
    for package in PACKAGES:
        lines = run(cli + ["show",package]).decode().splitlines()
        found = {line.split("=",1)[0].split(".")[1] for line in lines
                 if "=" in line and line.split("=",1)[0].count(".")==1}
        if found != sections[package]:
            raise RuntimeError("unexpected or stale sections: " + package)
        if (root / "etc/config" / package).read_text() != "config fixture 'untouched'\n":
            raise RuntimeError("private staging escaped")
    if list((root / "tmp/.uci").iterdir()) or list(delta.iterdir()):
        raise RuntimeError("unexpected pending configuration")
    print(f"PASS: real UCI private commit/readback {mode}, guest={guest}", flush=True)

def main():
    if len(sys.argv)!=3 or os.geteuid()!=0:
        raise SystemExit("CI-only invocation: stock archive and synthetic renderer, disposable root")
    archive, renderer = map(lambda p:Path(p).resolve(),sys.argv[1:])
    with tempfile.TemporaryDirectory(prefix="nf-private-uci-") as tmp:
        work = Path(tmp)
        root = work / "root"
        extract(archive,work,root)
        for mode in ("dhcp","pppoe","wisp"):
            for guest in (0,1):
                stage(root,renderer,mode,guest)
        print("PASS: six private clean-baseline plans; no activation or router contact")

if __name__=="__main__":
    main()
