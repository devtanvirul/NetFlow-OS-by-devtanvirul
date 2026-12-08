"""Read-only, offline comparison of official and ImageBuilder x86 boot data."""
import gzip
import hashlib
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def inspect(archive, work):
    work.mkdir()
    raw = work / "disk.raw"
    with gzip.open(archive, "rb") as source, raw.open("wb") as dest:
        shutil.copyfileobj(source, dest)
    table = json.loads(subprocess.check_output(["sfdisk", "--json", raw]))["partitiontable"]
    sector = table.get("sectorsize", 512)
    parts = table["partitions"]
    if len(parts) != 2 or sector != 512:
        raise RuntimeError("unexpected x86 disk layout")
    start, size = parts[0]["start"], parts[0]["size"]
    if not 0 < start * sector <= 16 * 1024**2 or not 0 < size * sector <= 256 * 1024**2:
        raise RuntimeError("unexpected boot extent")
    if (start + size) * sector > raw.stat().st_size:
        raise RuntimeError("boot extent outside image")
    with raw.open("rb") as stream:
        pre = stream.read(start * sector)
        boot = work / "boot.raw"
        with boot.open("wb") as dest:
            remaining = size * sector
            while remaining:
                chunk = stream.read(min(remaining, 1024**2))
                if not chunk:
                    raise RuntimeError("short boot partition")
                dest.write(chunk)
                remaining -= len(chunk)
    print("Partition table:", json.dumps(table, sort_keys=True))
    print("Disk bytes:", raw.stat().st_size, "boot prefix SHA256:", hashlib.sha256(pre).hexdigest())
    print("Boot partition SHA256:", digest(boot))
    print(subprocess.check_output(["file", str(boot)], text=True).strip())
    for directory in ("/", "/boot", "/boot/grub", "/grub"):
        result = subprocess.run(["debugfs", "-R", "ls -l " + directory, boot],
                                capture_output=True, text=True, timeout=15)
        print(directory, result.stdout.strip())
    output = {}
    for label, candidates in (("grub", ("/boot/grub/grub.cfg", "/grub/grub.cfg")),
                              ("kernel", ("/boot/vmlinuz", "/vmlinuz", "/boot/bzImage", "/bzImage"))):
        for candidate in candidates:
            target = work / label
            target.unlink(missing_ok=True)
            subprocess.run(["debugfs", "-R", "dump " + candidate + " " + str(target), boot],
                           capture_output=True, timeout=30)
            if target.is_file() and target.stat().st_size:
                output[label] = digest(target)
                print(label, candidate, target.stat().st_size, output[label])
                if label == "grub":
                    print(target.read_text(errors="replace")[:16384])
                else:
                    print(subprocess.check_output(["file", str(target)], text=True).strip())
                break
        else:
            raise RuntimeError("missing boot " + label)
    return output


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: compare_boot_images.py stock.img.gz default.img.gz")
    with tempfile.TemporaryDirectory(prefix="nf-boot-compare-") as tmp:
        work = pathlib.Path(tmp)
        print("OFFICIAL STOCK", flush=True)
        stock = inspect(pathlib.Path(sys.argv[1]), work / "stock")
        print("DEFAULT IMAGEBUILDER", flush=True)
        default = inspect(pathlib.Path(sys.argv[2]), work / "default")
        for key in stock:
            print(key, "identical" if stock[key] == default[key] else "different")
        print("PASS: offline boot comparison completed (not reboot qualification)")


if __name__ == "__main__":
    main()
