"""Boot actual pinned OpenWrt in an isolated NIC-less QEMU VM; never a router."""
import gzip
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import urllib.request
import pexpect
from vm_diagnostics import report as qmp_report, serial_classification
from boot_deadline import BootDeadline, BootDeadlineExpired, same_warm_process

ROOT=pathlib.Path(__file__).resolve().parents[2]
WARM=os.environ.get('NF_WARM_REBOOT')=='1'
STACK=os.environ.get('NF_NATIVE_NDS_IMAGE_DIR')
if STACK and not WARM:raise RuntimeError('integrated native lab requires warm boot mode')
ISOLATION=os.environ.get('NF_QA_ISOLATION_MODE','')
if ISOLATION not in ('','clean','injected','setup') or (ISOLATION and not (STACK and WARM)):
    raise RuntimeError('invalid isolated control mode')
URL='https://downloads.openwrt.org/releases/25.12.6/targets/x86/64/openwrt-25.12.6-x86-64-generic-ext4-combined.img.gz'
SHA='f8538784d0288b4133a99ac2a68443e4922ffde6343e80df56a5882364b9d499'
# Official release kmod matching the pinned stock guest kernel ABI.
BRIDGE_APK='kmod-nft-bridge-6.12.112-r1.apk'
BRIDGE_URL='https://downloads.openwrt.org/releases/25.12.6/targets/x86/64/kmods/6.12.112-1-b4125196ecec75391093e1e2edeba490/'+BRIDGE_APK
BRIDGE_SHA='f4c33a1df64441b06c49a8961b52dafc3d367c81ddaf4a947be87079140b535a'
def run(*args,**kwargs):
    return subprocess.run(args,check=True,**kwargs)
with tempfile.TemporaryDirectory() as t:
    p=pathlib.Path(t); compressed=p/'image.gz'; image=p/'image.raw'; part=p/'rootfs.img'
    if STACK:
        source=pathlib.Path(STACK)/'native-stack.img.gz'
        expected=(pathlib.Path(STACK)/'sha256').read_text().strip()
        if not __import__('re').fullmatch('[0-9a-f]{64}',expected):raise RuntimeError('invalid local image hash')
        shutil.copyfile(source,compressed)
    else:
        urllib.request.urlretrieve(URL,compressed)
        expected=SHA
    if hashlib.sha256(compressed.read_bytes()).hexdigest()!=expected:raise RuntimeError('image checksum mismatch')
    with gzip.open(compressed,'rb') as a,image.open('wb') as b:shutil.copyfileobj(a,b)
    if ISOLATION!='clean':
        table=json.loads(subprocess.check_output(['sfdisk','--json',image]))['partitiontable']
        sector=table.get('sectorsize',512); root=table['partitions'][1]
        run('dd',f'if={image}',f'of={part}',f'bs={sector}',f'skip={root["start"]}',f'count={root["size"]}','status=none')
        run('make','-f','packaging/openwrt/native.mk',f'OUT={p}/out','CFLAGS=-Os -Wall -Wextra -Werror','LDFLAGS=-static','LDLIBS=-lm -ldl -pthread',cwd=ROOT)
        stage=p/'stage'; share=stage/'usr/share/netflow-candidate'; lib=stage/'usr/libexec/netflow-candidate'
        share.mkdir(parents=True);lib.mkdir(parents=True);(stage/'root').mkdir()
        repo=stage/'root/bridge-repo';repo.mkdir()
        bridge=repo/BRIDGE_APK
        urllib.request.urlretrieve(BRIDGE_URL,bridge)
        if hashlib.sha256(bridge.read_bytes()).hexdigest()!=BRIDGE_SHA:raise RuntimeError('bridge APK checksum mismatch')
        index=repo/'packages.adb'
        urllib.request.urlretrieve(BRIDGE_URL.rsplit('/',1)[0]+'/packages.adb',index)
        if hashlib.sha256(index.read_bytes()).hexdigest()!='ce8105f6fe7a6070c5964fd02174d637606ccf96d6d8f42078e6efe726a0c6cb':raise RuntimeError('bridge repository index checksum mismatch')
        if not STACK:
            for n in ('db-init','bootstrap','provision','tx-watchdog'):shutil.copy2(p/'out'/n,lib/n)
        # Integrated mode keeps the actual x86 musl SDK package binaries and web roots.
        # The publisher remains a separately built guest-only fixture.
        # Lab-only publisher, never packaged in the production candidate.
        run('cc','-Os','-Wall','-Wextra','-Werror','-static','-Isrc',
            'tests/native-openwrt/uci_transaction.c','src/config_journal.c',
            '-lsqlite3','-lm','-ldl','-pthread','-o',lib/'uci-transaction',cwd=ROOT)
        shutil.copyfile(ROOT/'tests/native-openwrt/boot-guard-probe.init',stage/'root/boot-guard-probe.init')
        shutil.copytree(ROOT/'db',share/'db')
        shutil.copytree(ROOT/'integration/openwrt',share/'integration')
        if not STACK:
            run('sh',ROOT/'packaging/openwrt/web-roots.sh',ROOT/'ui',p/'out',share/'www')
        else:
            for n in ('stack-topology.init','stack-opennds.init','stack-guest.sh'):
                shutil.copyfile(ROOT/'tests/native-openwrt'/n,stage/'root'/n)
            (stage/'root/.netflow-native-stack-fixture').touch()
        shutil.copyfile(ROOT/'tests/native-openwrt/vm-guest.sh',stage/'root/netflow-lab.sh')
        (stage/'root/.netflow-qemu-fixture').touch()
        archive=p/'lab.tar.gz';run('tar','--owner=0','--group=0','--numeric-owner','-czf',archive,'-C',stage,'.')
        run('debugfs','-w','-R',f'write {archive} /root/netflow-lab.tar.gz',part)
        if 'Inode:' not in subprocess.check_output(['debugfs','-R','stat /root/netflow-lab.tar.gz',part],text=True):raise RuntimeError('guest archive not written')
        run('dd',f'if={part}',f'of={image}',f'bs={sector}',f'seek={root["start"]}','conv=notrunc','status=none')
    # Integrated candidate uses the alternative legacy PC chipset to investigate
    # the reproducible GRUB-to-kernel warm-reset stall. Stock cold/warm jobs
    # retain q35. Same guest reboot, boot-ID and security assertions; no retry.
    machine='pc' if STACK else 'q35'
    reset_log=p/'qemu-reset.log'
    qmp_path=p/'qmp.sock'
    def boot():
        return pexpect.spawn('qemu-system-x86_64',([] if WARM else ['-no-reboot'])+['-D',str(reset_log),'-d','cpu_reset','-machine',machine,'-accel','tcg,thread=single','-m','512','-smp','1','-nic','none','-display','none','-serial','stdio','-monitor','none','-qmp',f'unix:{qmp_path},server=on,wait=off','-drive',f'file={image},format=raw,if=virtio'],encoding='utf-8',codec_errors='replace',timeout=240)
    boot_started=__import__('time').monotonic()
    q=boot()
    def expect(pattern, deadline=None, cap=None):
        if deadline is None:
            return q.expect(pattern) if cap is None else q.expect(pattern,timeout=cap)
        try:
            result=q.expect(pattern,timeout=deadline.remaining(cap))
            deadline.remaining()
            return result
        except BootDeadlineExpired:
            raise pexpect.TIMEOUT('absolute boot deadline') from None
    def console(deadline=None):
        expect('Please press Enter to activate this console',deadline)
        q.sendline('')
        expect(r'root@[^:\r\n]+:[^\r\n]*# ',deadline)
        # The first ash prompt may appear while boot messages are still
        # arriving. Prove command input works before the boot-ID assertion.
        # Retries apply only to this read-only synchronization probe.
        for attempt in range(6):
            q.sendline('printf "\\nNF_%s\\n" CONSOLE_READY')
            if expect([r'\r*\nNF_CONSOLE_READY\r*\n',pexpect.TIMEOUT],deadline,10)==0:
                return
        print('FAIL: guest console synchronization',flush=True)
        raise RuntimeError('guest console did not accept synchronization probe')
    def command(cmd,deadline=None):
        # Echoed command cannot match the split sentinel until execution completes.
        q.sendline(cmd+'; rc=$?; printf "\\nNF_%s:%s\\n" DONE "$rc"')
        expect(r'NF_DONE:(\d+)',deadline)
        if cmd=='sh /root/netflow-lab.sh reboot-check' or cmd.endswith('sh /root/netflow-lab.sh setup') or cmd=='sh /root/netflow-lab.sh prepare-reboot' or cmd.startswith('sh /root/stack-guest.sh '):
            # Guest measurements are fixed read-only categories; no secrets.
            for line in q.before.splitlines():
                if line.startswith(('PASS:','MEASURE:', 'MemTotal:', 'MemAvailable:', 'MemFree:', 'Filesystem', '/dev/')) or __import__('re').fullmatch(r'\d+ \d+',line.strip()):
                    print(line,flush=True)
        if q.match.group(1)!='0':
            print('FAIL: guest assertion',flush=True)
            raise RuntimeError('guest assertion failed')
    def boot_id(deadline=None):
        q.sendline('printf "\\nNF_%s:%s\\n" BOOT_ID "$(cat /proc/sys/kernel/random/boot_id)"')
        expect(r'\r*\nNF_BOOT_ID:([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\r*\n',deadline)
        return q.match.group(1)
    def control_identity(started):
        deadline=BootDeadline(started)
        expect('Please press Enter to activate this console',deadline)
        q.sendline('')
        expect(r'root@[^:\r\n]+:[^\r\n]*# ',deadline)
        return boot_id(deadline)
    if ISOLATION:
        control_phase='first'
        try:
            first=control_identity(boot_started)
            print('Isolation: first boot PASS',flush=True)
            if ISOLATION=='setup':
                control_phase='setup'
                command('for i in $(seq 1 45); do if ubus call system board >/dev/null 2>&1 && nft list table inet fw4 >/dev/null 2>&1; then break; fi; sleep 1; done; ubus call system board >/dev/null && nft list table inet fw4 >/dev/null && sleep 3')
                command('tar -xzf /root/netflow-lab.tar.gz -C / && sh /root/netflow-lab.sh setup')
                command('test ! -e /etc/netflow/uci-journal/live.pending && test ! -e /etc/init.d/netflow-boot-probe')
                print('Isolation: setup without pending transaction PASS',flush=True)
            control_phase='warm'
            original_pid=q.pid
            started=__import__('time').monotonic()
            q.sendline('sync; reboot')
            second=control_identity(started)
            if not same_warm_process(original_pid,q.pid,q.isalive(),first,second):
                print('Isolation: reboot identity FAIL',flush=True)
                raise SystemExit(1)
            print('Isolation: warm reboot PASS',flush=True)
            raise SystemExit(0)
        except pexpect.TIMEOUT:
            if control_phase=='warm':
                print('Isolation: warm console timeout',flush=True)
                qmp_report(qmp_path)
                raise SystemExit(76) from None
            print('Isolation: other failure',flush=True)
            raise SystemExit(1) from None
        except (pexpect.EOF,RuntimeError):
            print('Isolation: other failure',flush=True)
            raise SystemExit(1) from None
        finally:
            q.close(force=True)
    phase='initial console'
    try:
        initial_deadline=BootDeadline(boot_started)
        console(initial_deadline)
        phase='initial readiness'
        command('for i in $(seq 1 45); do if ubus call system board >/dev/null 2>&1 && nft list table inet fw4 >/dev/null 2>&1; then break; fi; sleep 1; done; ubus call system board >/dev/null && nft list table inet fw4 >/dev/null && sleep 3',initial_deadline)
        first_boot=boot_id(initial_deadline)
        command('tar -xzf /root/netflow-lab.tar.gz -C / && sh /root/netflow-lab.sh setup')
        print('PASS: actual QEMU OpenWrt native procd web restart and fw4 reload',flush=True)
        command('sh /root/netflow-lab.sh prepare-reboot')
        phase='transaction reboot console'
        if WARM:
            # Keep the same QEMU process and require a new guest boot sequence.
            original_pid=q.pid
            reboot_deadline=BootDeadline(__import__('time').monotonic())
            q.sendline('sync; reboot')
            console(reboot_deadline)
        else:
            q.sendline('sync; poweroff')
            q.expect(pexpect.EOF,timeout=90)
            q.close()
            reboot_deadline=BootDeadline(__import__('time').monotonic())
            q=boot()
            console(reboot_deadline)
        phase='transaction reboot readiness'
        command('for i in $(seq 1 45); do if ubus call system board >/dev/null 2>&1 && nft list table inet fw4 >/dev/null 2>&1; then break; fi; sleep 1; done; ubus call system board >/dev/null && nft list table inet fw4 >/dev/null && sleep 3',reboot_deadline)
        phase='transaction reboot identity'
        second_boot=boot_id(reboot_deadline)
        if second_boot==first_boot or (WARM and not same_warm_process(original_pid,q.pid,q.isalive(),first_boot,second_boot)):
            raise RuntimeError('guest kernel did not reboot in required process')
        phase='transaction reboot assertions'
        command('sh /root/netflow-lab.sh reboot-check')
        print('PASS: actual QEMU '+('warm reboot' if WARM else 'cold boot')+' preserved device identity and restored native web service',flush=True)
        if STACK:
            command('sh /root/stack-guest.sh setup')
            before_stack_boot=boot_id()
            phase='stack reboot console'
            original_pid=q.pid
            stack_deadline=BootDeadline(__import__('time').monotonic())
            q.sendline('sync; reboot')
            console(stack_deadline)
            phase='stack reboot readiness'
            command('for i in $(seq 1 45); do if ubus call system board >/dev/null 2>&1 && nft list table inet fw4 >/dev/null 2>&1; then break; fi; sleep 1; done; ubus call system board >/dev/null && nft list table inet fw4 >/dev/null',stack_deadline)
            phase='stack reboot identity'
            after_stack_boot=boot_id(stack_deadline)
            if not same_warm_process(original_pid,q.pid,q.isalive(),before_stack_boot,after_stack_boot):
                raise RuntimeError('integrated guest did not reboot in required process')
            command('sh /root/stack-guest.sh check')
            print('PASS: actual integrated native musl openNDS/procd/fw4/uhttpd boot and restart',flush=True)
    except pexpect.TIMEOUT:
        print('FAIL: QEMU console timeout',flush=True)
        print('Boot phase: '+phase,flush=True)
        print('Serial stage: '+serial_classification(q.before),flush=True)
        qmp_report(qmp_path)
        # A dedicated nonzero status permits one distinct, diagnostic-only
        # chipset comparison on the same immutable source image.
        raise SystemExit(75 if STACK and phase=='transaction reboot console' else 1) from None
    finally:
        q.close(force=True)
