"""Publish only fixed lab summaries; retain no raw output or candidate artifacts."""
import subprocess
import sys
import tempfile

ALLOWED = frozenset(s.encode('ascii') for s in (
    'PASS: disposable QEMU guest and native procd PID 1 verified',
    'PASS: matching guest bridge module installed from verified signed repository index',
    'PASS: actual procd respawned independent recovery watchdog',
    'PASS: actual procd respawn recovered unconfirmed five-file transaction',
    'PASS: guest native procd web service start/restart and fw4 reload',
    'PASS: actual QEMU OpenWrt native procd web restart and fw4 reload',
    'PASS: real unconfirmed session-owned transaction durably present before reboot',
    'PASS: early boot installed both transaction guard tables while journal pending',
    'PASS: actual reboot restored exact five-file baseline and cleared guard only after recovery',
    'PASS: guest full reboot restored procd web listeners and preserved identity',
    'PASS: actual QEMU warm reboot preserved device identity and restored native web service',
    'PASS: actual native openNDS, fw4, policy and two uhttpd listeners started under procd',
    'PASS: actual native openNDS, fw4, policy and two uhttpd listeners restored after reboot',
    'PASS: guarded actual native daemon and web/policy restart',
    'PASS: actual integrated native musl openNDS/procd/fw4/uhttpd boot and restart',
    'PASS: both locally built APK signatures verified with isolated SDK public key; empty trust rejected',
    'PASS: separate x86 native stack image built with required packages',
    'FAIL: guest console synchronization', 'FAIL: guest assertion',
    'FAIL: QEMU console timeout', 'QMP state: running', 'QMP state: paused',
    'QMP state: shutdown', 'QMP state: prelaunch', 'QMP state: other',
    'QMP early boot: known repeated PC', 'QMP early boot: other or unavailable',
    'QMP diagnostic unavailable',
    'Boot phase: initial console', 'Boot phase: initial readiness',
    'Boot phase: transaction reboot console', 'Boot phase: transaction reboot identity',
    'Boot phase: stack reboot console', 'Boot phase: stack reboot readiness',
    'Serial stage: unavailable', 'Serial stage: no recognized marker',
    'Serial stage: bootloader menu', 'Serial stage: bootloader handoff',
    'Serial stage: kernel output', 'Serial stage: console activation',
    'QMP progress: outside guard or unavailable', 'QMP progress: early PC changed',
    'QMP progress: other repeated early PC', 'QMP progress: known PC progress unavailable',
    'QMP progress: known PC equal backward progress', 'QMP progress: known PC unchanged counters',
    'QMP progress: known PC other counter change',
    'QMP mode first: unavailable', 'QMP mode later: unavailable',
    'QMP mode first: real mode', 'QMP mode later: real mode',
    'QMP mode first: protected paging off', 'QMP mode later: protected paging off',
    'QMP mode first: protected paging on', 'QMP mode later: protected paging on',
    'QMP mode first: long mode active', 'QMP mode later: long mode active',
))

def approved(line):
    # Exact comparison; never prefix matching, substring matching or raw errors.
    value = line.rstrip(b'\r\n')
    return value if value in ALLOWED else None

def summaries(stream):
    while True:
        line = stream.readline(4096)
        if not line:
            break
        if len(line) == 4096 and not line.endswith(b'\n'):
            while line and not line.endswith(b'\n'):
                line = stream.readline(4096)
            continue
        value = approved(line)
        if value is not None:
            yield value.decode('ascii')

def exit_status(code):
    return code if 0 <= code <= 255 else 1

def self_test():
    import io
    from vm_diagnostics import serial_classification, progress_classification, cpu_mode_classification
    if serial_classification("GNU GRUB\nBooting 'OpenWrt'\nLinux version 6.12\nsynthetic private text") != 'kernel output':
        raise SystemExit('FAIL: serial classification fixture')
    if serial_classification('synthetic private text') != 'no recognized marker':
        raise SystemExit('FAIL: serial absence fixture')
    if serial_classification("GNU GRUB\nBoot\x1b[0ming \x1b[1m'OpenWrt'\x1b[0m") != 'bootloader handoff':
        raise SystemExit('FAIL: ANSI handoff fixture')
    if serial_classification("GNU GRUB\n\x1b]0;Linux version 6.12\x07") != 'bootloader menu':
        raise SystemExit('FAIL: OSC fixture')
    for cr0, efer, expected in (
        ('00000010','0000000000000000','real mode'),
        ('00000011','0000000000000000','protected paging off'),
        ('80000011','0000000000000000','protected paging on'),
        ('80050033','0000000000000500','long mode active'),
    ):
        if cpu_mode_classification(f'CR0={cr0} EFER={efer}') != expected:
            raise SystemExit('FAIL: CPU mode fixture')
    if cpu_mode_classification('synthetic private text') != 'unavailable':
        raise SystemExit('FAIL: CPU mode absence fixture')
    def regs(n):
        return ('CPU#0\nEIP=0293d01e CR0=00000011 A20=1 SMM=0\n'
                'CS =0008 00000000 ffffffff 00cf9a00 DPL=0 CS32\n'
                'EFER=0000000000000000\n'
                f'ECX={n:08x} ESI={n+16:08x} EDI={n+32:08x}\n')
    if progress_classification(regs(128),regs(127)) != 'known PC equal backward progress':
        raise SystemExit('FAIL: QMP progress fixture')
    if progress_classification(regs(128),regs(128)) != 'known PC unchanged counters':
        raise SystemExit('FAIL: QMP unchanged fixture')
    if progress_classification(regs(128),None) != 'outside guard or unavailable':
        raise SystemExit('FAIL: QMP missing fixture')
    good = b'FAIL: QEMU console timeout'
    bad = (b'PASS: arbitrary synthetic sensitive text', b'QMP state: running EXTRA',
           b'prefix ' + good, good + b' EXTRA', b'\x1b[0m' + good,
           b'x' * 4096 + good, b'raw candidate register sample')
    data = b'\n'.join((good, *bad, b'QMP state: running')) + b'\n'
    if list(summaries(io.BytesIO(data))) != [good.decode(), 'QMP state: running']:
        raise SystemExit('FAIL: safe output fixtures')
    if [exit_status(n) for n in (0, 1, 7, -9)] != [0, 1, 7, 1]:
        raise SystemExit('FAIL: exit status fixtures')
    print('PASS: safe output fixtures and exit status mapping', flush=True)

def main():
    modes = {'build': ['sh', 'scripts/build_openwrt.sh'],
             'vm': ['/usr/bin/python3', 'tests/native-openwrt/vm.py']}
    if len(sys.argv) != 2 or sys.argv[1] not in (*modes, '--self-test'):
        return 1
    mode = sys.argv[1]
    if mode == '--self-test':
        self_test()
        return 0
    # Anonymous temporary file; no raw console, reset, register or build log export.
    with tempfile.TemporaryFile(mode='w+b') as raw:
        result = subprocess.run(modes[mode], stdout=raw, stderr=subprocess.STDOUT)
        raw.seek(0)
        for line in summaries(raw):
            print(line, flush=True)
    print(('PASS' if result.returncode == 0 else 'FAIL') + ': isolated ' + mode,
          flush=True)
    return exit_status(result.returncode)

if __name__ == '__main__':
    raise SystemExit(main())
