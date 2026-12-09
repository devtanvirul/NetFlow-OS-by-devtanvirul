"""Publish only fixed lab summaries; retain no raw output or candidate artifacts."""
import hashlib
import os
import pathlib
import re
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
    'Boot phase: transaction reboot readiness', 'Boot phase: transaction reboot assertions',
    'Boot phase: stack reboot console', 'Boot phase: stack reboot readiness',
    'Boot phase: stack reboot identity',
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
    'Isolation: first boot PASS', 'Isolation: setup without pending transaction PASS',
    'Isolation: warm reboot PASS', 'Isolation: warm console timeout',
    'Isolation: reboot identity FAIL', 'Isolation: other failure',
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

def should_compare(code):
    return code == 75


def isolation_controls(run):
    """Adaptive distinct controls; stop as soon as a layer is discriminated."""
    setup = run('setup')
    if setup != 76:
        return
    clean = run('clean')
    if clean == 0:
        run('injected')


def integrated_digest(directory):
    """Check the local image and its declared digest without publishing either."""
    directory = pathlib.Path(directory)
    expected = (directory / 'sha256').read_text().strip()
    if not re.fullmatch('[0-9a-f]{64}', expected):
        raise ValueError('invalid image digest')
    with (directory / 'native-stack.img.gz').open('rb') as stream:
        actual = hashlib.file_digest(stream, 'sha256').hexdigest()
    if actual != expected:
        raise ValueError('image digest mismatch')
    return actual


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
    if [should_compare(n) for n in (0, 1, 75, -9)] != [False, False, True, False]:
        raise SystemExit('FAIL: comparison selection fixture')
    for values, wanted in (
        ([0], ['setup']), ([1], ['setup']), ([76,76], ['setup','clean']),
        ([76,1], ['setup','clean']), ([76,0,76], ['setup','clean','injected']),
        ([76,0,0], ['setup','clean','injected']),
    ):
        calls=[]
        results=iter(values)
        def mock(mode):
            calls.append(mode)
            return next(results)
        isolation_controls(mock)
        if calls!=wanted:
            raise SystemExit('FAIL: isolation selection fixture')
    with tempfile.TemporaryDirectory() as folder:
        path = pathlib.Path(folder)
        (path / 'native-stack.img.gz').write_bytes(b'synthetic fixture')
        expected = hashlib.sha256(b'synthetic fixture').hexdigest()
        (path / 'sha256').write_text(expected)
        if integrated_digest(path) != expected:
            raise SystemExit('FAIL: image digest fixture')
        (path / 'native-stack.img.gz').write_bytes(b'changed fixture')
        try:
            integrated_digest(path)
        except ValueError:
            pass
        else:
            raise SystemExit('FAIL: changed image accepted')
    print('PASS: safe output fixtures and exit status mapping', flush=True)

def run_filtered(argv, env, diagnostic=False):
    with tempfile.TemporaryFile(mode='w+b') as raw:
        result = subprocess.run(argv, env=env, stdout=raw, stderr=subprocess.STDOUT)
        raw.seek(0)
        for line in summaries(raw):
            if not diagnostic or line.startswith(('Isolation: ', 'QMP ')):
                print(line, flush=True)
    return result.returncode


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
    env = os.environ.copy()
    env.pop('NF_QA_CHIPSET_COMPARISON', None)
    env.pop('NF_QA_ISOLATION_MODE', None)
    if mode == 'build':
        code = run_filtered(modes[mode], env)
        print(('PASS' if code == 0 else 'FAIL') + ': isolated build', flush=True)
        return exit_status(code)
    directory = env.get('NF_NATIVE_NDS_IMAGE_DIR')
    if not directory or env.get('NF_WARM_REBOOT') != '1':
        print('FAIL: integrated comparison environment', flush=True)
        return 1
    try:
        original = integrated_digest(directory)
    except (OSError, ValueError):
        print('FAIL: integrated image identity', flush=True)
        return 1
    print('Primary gate: pc chipset', flush=True)
    primary = run_filtered(modes[mode], env)
    try:
        if integrated_digest(directory) != original:
            raise ValueError('changed image')
    except (OSError, ValueError):
        print('FAIL: integrated image identity', flush=True)
        return 1
    print(('PASS' if primary == 0 else 'FAIL') + ': isolated vm', flush=True)
    if should_compare(primary):
        def control(mode):
            if integrated_digest(directory) != original:
                raise ValueError('changed image')
            control_env = dict(env, NF_QA_ISOLATION_MODE=mode)
            print('Diagnostic only: '+mode+' control, same source image', flush=True)
            code = run_filtered(modes['vm'], control_env, diagnostic=True)
            if integrated_digest(directory) != original:
                raise ValueError('changed image')
            print('Diagnostic only: '+mode+' '+('PASS' if code==0 else 'FAIL'),flush=True)
            return code
        try:
            isolation_controls(control)
        except (OSError,ValueError):
            print('FAIL: integrated image identity or control setup',flush=True)
            return 1
    return exit_status(primary)

if __name__ == '__main__':
    raise SystemExit(main())
