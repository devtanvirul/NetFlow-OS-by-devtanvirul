"""Stock-image PC/TCG boot control only; not an integrated release test."""
import gzip
import os
import hashlib
import pathlib
import shutil
import tempfile
import time
import urllib.request

import pexpect
from vm_diagnostics import report as qmp_report
from observe_jit_counters import report as jit_report

URL = "https://downloads.openwrt.org/releases/25.12.6/targets/x86/64/openwrt-25.12.6-x86-64-generic-ext4-combined.img.gz"
SHA = "f8538784d0288b4133a99ac2a68443e4922ffde6343e80df56a5882364b9d499"
BOOT_LIMIT = 240

def console(q, deadline):
    def expect(pattern):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise pexpect.TIMEOUT("stock boot deadline exceeded")
        q.expect(pattern, timeout=remaining)
    expect("Please press Enter to activate this console")
    q.sendline("")
    expect(r"root@[^:\r\n]+:[^\r\n]*# ")
    # Prompt can precede a usable shell; retry only this read-only probe.
    for _ in range(6):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        q.sendline('printf "\\nNF_%s:%s\\n" STOCK_BOOT "$(cat /proc/sys/kernel/random/boot_id)"')
        if q.expect([r"\r*\nNF_STOCK_BOOT:([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\r*\n", pexpect.TIMEOUT], timeout=min(10, remaining)) == 0:
            return q.match.group(1)
    raise pexpect.TIMEOUT("stock boot ID synchronization failed")

def main():
    with tempfile.TemporaryDirectory(prefix="nf-stock-pc-") as tmp:
        p = pathlib.Path(tmp)
        archive = p / "stock.gz"
        image = p / "stock.raw"
        qmp = p / "qmp.sock"
        urllib.request.urlretrieve(URL, archive)
        if hashlib.sha256(archive.read_bytes()).hexdigest() != SHA:
            raise RuntimeError("stock image checksum mismatch")
        with gzip.open(archive, "rb") as source, image.open("wb") as dest:
            shutil.copyfileobj(source, dest)
        print("Verified pinned stock image:", SHA, flush=True)
        q = pexpect.spawn(os.environ["NF_QEMU_BIN"], [
            "-L", "/usr/share/qemu", "-bios", "/usr/share/seabios/bios-256k.bin",
            "-D", str(p / "reset.log"), "-d", "cpu_reset",
            "-machine", "pc", "-accel", "tcg,thread=single",
            "-m", "512", "-smp", "1", "-nic", "none",
            "-display", "none", "-serial", "stdio", "-monitor", "none",
            "-qmp", f"unix:{qmp},server=on,wait=off",
            "-drive", f"file={image},format=raw,if=virtio",
        ], encoding="utf-8", codec_errors="replace", timeout=BOOT_LIMIT)
        phase = "initial boot"
        try:
            first = console(q, time.monotonic() + BOOT_LIMIT)
            # Wait until stock services are ready before issuing the guest reboot.
            q.sendline('for i in $(seq 1 45); do ubus call system board >/dev/null 2>&1 && nft list table inet fw4 >/dev/null 2>&1 && break; sleep 1; done; ubus call system board >/dev/null && nft list table inet fw4 >/dev/null && printf "\\nNF_%s\\n" STOCK_READY')
            q.expect(r"\r*\nNF_STOCK_READY\r*\n", timeout=60)
            print("PASS: stock PC/TCG cold boot and fw4 readiness", flush=True)
            jit_report(qmp, "before-reboot")
            phase = "same-process warm reboot"
            deadline = time.monotonic() + BOOT_LIMIT
            q.sendline("sync; reboot")
            second = console(q, deadline)
            if first == second:
                raise RuntimeError("stock guest boot ID unchanged")
            print("PASS: stock PC/TCG same-process warm reboot within 240s; boot ID changed", flush=True)
            jit_report(qmp, "after-success")
        except pexpect.TIMEOUT:
            print("Stock control timeout:", phase, "console tail:", (q.before or "")[-1600:], flush=True)
            qmp_report(qmp)
            jit_report(qmp, "after-timeout")
            raise
        finally:
            q.close(force=True)

if __name__ == "__main__":
    main()
