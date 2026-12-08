"""Offline, read-only root partition comparison; no boot qualification."""
import gzip
import hashlib
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

# Only disposable, publicly sourced OpenWrt images; never production disks.
PATHS = (
    "/etc/inittab", "/etc/preinit", "/etc/rc.common", "/etc/init.d/boot",
    "/etc/init.d/done", "/etc/init.d/system", "/etc/config/system",
    "/etc/config/fstab", "/etc/openwrt_release", "/sbin/procd",
    "/sbin/reboot", "/sbin/ubus", "/lib/preinit/00_preinit.conf",
    "/lib/apk/db/installed", "/usr/lib/opkg/status",
)

def root_extent(table, disk_bytes):
    sector = table.get("sectorsize", 512)
    parts = table["partitions"]
    if sector != 512 or len(parts) != 2:
        raise ValueError("unexpected disk layout")
    start, size = (parts[1][key] * sector for key in ("start", "size"))
    first_end = (parts[0]["start"] + parts[0]["size"]) * sector
    if start < first_end or start <= 0 or not 0 < size <= 512 * 1024**2 or start + size > disk_bytes:
        raise ValueError("invalid root extent")
    return start, size

def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=60).stdout

def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()

def inspect(archive, work):
    work.mkdir()
    raw, root = work / "disk.raw", work / "root.raw"
    with gzip.open(archive, "rb") as source, raw.open("wb") as dest:
        shutil.copyfileobj(source, dest)
    table = json.loads(run("sfdisk", "--json", str(raw)))["partitiontable"]
    start, size = root_extent(table, raw.stat().st_size)
    with raw.open("rb") as source, root.open("wb") as dest:
        source.seek(start)
        remaining = size
        while remaining:
            chunk = source.read(min(remaining, 1024**2))
            if not chunk:
                raise ValueError("short root extent")
            dest.write(chunk)
            remaining -= len(chunk)
    header = run("dumpe2fs", "-h", str(root))
    # Keep only metadata useful for comparing filesystem construction.
    keys = ("Filesystem features", "Filesystem state", "Block size", "Block count",
            "Inode count", "Free blocks", "Free inodes", "Filesystem UUID")
    meta = dict(line.split(":", 1) for line in header.splitlines()
                if ":" in line and line.split(":", 1)[0] in keys)
    print(json.dumps({"extent": [start, size], "sha256": digest(root), "superblock": meta}, sort_keys=True))
    # debugfs defaults to read-only. Check inode type before dumping regular files.
    result = {}
    for path in PATHS:
        stat = run("debugfs", "-R", "stat " + path, str(root))
        match = re.search(r"Type:\s+(\S+)", stat)
        if not match:
            result[path] = {"type": "missing"}
            continue
        kind = match.group(1)
        entry = {"type": kind}
        if kind == "regular":
            target = work / "dump"
            target.unlink(missing_ok=True)
            run("debugfs", "-R", "dump " + path + " " + str(target), str(root))
            if not target.is_file():
                raise RuntimeError("could not extract " + path)
            entry.update(size=target.stat().st_size, sha256=digest(target))
            if path.endswith("/installed"):
                entry["packages"] = sorted(re.findall(r"^P:(.+)$", target.read_text(errors="replace"), re.M))
        elif kind == "symlink":
            link = re.search(r'Fast link dest: (.*)', stat)
            if link:
                entry["target"] = link.group(1)
        result[path] = entry
    if result["/etc/inittab"]["type"] != "regular" or result["/sbin/procd"]["type"] != "regular":
        raise RuntimeError("unexpected rootfs; required probes missing")
    if result["/lib/apk/db/installed"]["type"] == "missing" and result["/usr/lib/opkg/status"]["type"] == "missing":
        raise RuntimeError("package inventory missing")
    return result

def selftest():
    table = {"partitions": [{"start": 512, "size": 1024}, {"start": 2048, "size": 4096}]}
    assert root_extent(table, 6144 * 512) == (2048 * 512, 4096 * 512)
    for invalid, length in [(table, 6144 * 512 - 1), ({"partitions": [table["partitions"][0]]}, 10**8),
                            ({"partitions": [table["partitions"][0], {"start": 1024, "size": 4096}]}, 10**8)]:
        try:
            root_extent(invalid, length)
        except ValueError:
            continue
        raise AssertionError("invalid extent accepted")
    print("PASS: root extent bounds fixtures")

def main():
    selftest()
    if len(sys.argv) == 2 and sys.argv[1] == "--selftest":
        return
    if len(sys.argv) != 3:
        raise SystemExit("usage: compare_rootfs.py stock.img.gz default.img.gz")
    with tempfile.TemporaryDirectory(prefix="nf-rootfs-compare-") as tmp:
        work = pathlib.Path(tmp)
        print("OFFICIAL STOCK", flush=True)
        stock = inspect(pathlib.Path(sys.argv[1]), work / "stock")
        print("DEFAULT IMAGEBUILDER", flush=True)
        default = inspect(pathlib.Path(sys.argv[2]), work / "default")
        for path in PATHS:
            a, b = stock[path], default[path]
            print(json.dumps({"path": path, "identical": a == b, "stock": a, "default": b}, sort_keys=True))
        print("PASS: offline rootfs comparison completed (not warm-reboot qualification)")

if __name__ == "__main__":
    main()
