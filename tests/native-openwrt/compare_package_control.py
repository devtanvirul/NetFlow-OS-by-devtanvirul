"""Verify stock-matched package names and report version/init-script differences offline."""
import gzip
import json
import pathlib
import subprocess
import sys
import tempfile

from compare_rootfs import root_extent

def parse_apk(text):
    packages = {}
    for record in text.strip().split("\n\n"):
        fields = dict(line.split(":", 1) for line in record.splitlines()
                      if len(line) > 1 and line[1] == ":")
        if "P" not in fields or "V" not in fields:
            raise ValueError("APK record missing name/version")
        if fields["P"] in packages:
            raise ValueError("duplicate package")
        packages[fields["P"]] = fields["V"]
    if not packages:
        raise ValueError("empty APK inventory")
    return packages

def inspect(archive, directory):
    directory.mkdir()
    disk = directory / "disk.raw"
    root = directory / "root.raw"
    with gzip.open(archive, "rb") as source, disk.open("wb") as dest:
        while chunk := source.read(1024**2):
            dest.write(chunk)
    table = json.loads(subprocess.check_output(["sfdisk", "--json", str(disk)]))["partitiontable"]
    start, size = root_extent(table, disk.stat().st_size)
    with disk.open("rb") as source, root.open("wb") as dest:
        source.seek(start)
        while size:
            chunk = source.read(min(size, 1024**2))
            if not chunk:
                raise ValueError("short root extent")
            dest.write(chunk)
            size -= len(chunk)
    def debug(command):
        return subprocess.run(["debugfs", "-R", command, str(root)], check=True,
                              capture_output=True, text=True, timeout=60).stdout
    db = directory / "installed"
    debug("dump /lib/apk/db/installed " + str(db))
    packages = parse_apk(db.read_text())
    links = debug("ls -p /etc/rc.d")
    if not links.strip():
        raise RuntimeError("missing rc.d listing")
    names = sorted(line.split("/")[5] for line in links.splitlines()
                   if len(line.split("/")) > 5 and line.split("/")[5].startswith(("S", "K")))
    return packages, names

def selftest():
    assert parse_apk("P:a\nV:1\n\nP:b\nV:2\n") == {"a": "1", "b": "2"}
    for bad in ("", "P:a", "P:a\nV:1\n\nP:a\nV:2"):
        try:
            parse_apk(bad)
        except ValueError:
            continue
        raise AssertionError("malformed inventory accepted")
    print("PASS: APK parser fixtures")

def main():
    selftest()
    if len(sys.argv) != 3:
        raise SystemExit("usage: compare_package_control.py stock.img.gz candidate.img.gz")
    with tempfile.TemporaryDirectory(prefix="nf-pkg-control-") as tmp:
        p = pathlib.Path(tmp)
        stock, stock_init = inspect(pathlib.Path(sys.argv[1]), p / "stock")
        candidate, candidate_init = inspect(pathlib.Path(sys.argv[2]), p / "candidate")
        missing, extra = sorted(stock.keys() - candidate.keys()), sorted(candidate.keys() - stock.keys())
        versions = {k: [stock[k], candidate[k]] for k in sorted(stock.keys() & candidate.keys())
                    if stock[k] != candidate[k]}
        print(json.dumps({"stock_count": len(stock), "candidate_count": len(candidate),
                          "missing": missing, "extra": extra, "version_differences": versions,
                          "stock_rcd": stock_init, "candidate_rcd": candidate_init}, sort_keys=True))
        if missing or extra:
            raise RuntimeError("package-name control not matched")
        print("PASS: stock package names matched; versions and rc.d differences reported")

if __name__ == "__main__":
    main()
