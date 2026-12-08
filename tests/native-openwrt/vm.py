"""Boot actual pinned OpenWrt in an isolated NIC-less QEMU VM; never a router."""
import contextlib
import gzip
import io
import platform
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import urllib.request
import pexpect
from vm_diagnostics import report as qmp_report

ROOT=pathlib.Path(__file__).resolve().parents[2]
WARM=os.environ.get('NF_WARM_REBOOT')=='1'
EVIDENCE=os.environ.get('NF_VM_EVIDENCE_DIR')
# This pinned guest is x86_64 BIOS, not AArch64 UEFI. Do not relax the
# existing 240-second deadline for a different architecture.
BOOT_TIMEOUT=240
STACK=os.environ.get('NF_NATIVE_NDS_IMAGE_DIR')
if STACK and not WARM:raise RuntimeError('integrated native lab requires warm boot mode')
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
    table=json.loads(subprocess.check_output(['sfdisk','--json',image]))['partitiontable']
    sector=table.get('sectorsize',512); root=table['partitions'][1]
    evidence=pathlib.Path(EVIDENCE) if EVIDENCE else p/'evidence'
    evidence.mkdir(mode=0o700,parents=True,exist_ok=True)
    (evidence/'partition-before.json').write_text(json.dumps(table,indent=2)+'\n')
    print('LAB: runner='+platform.machine()+' guest=x86_64 accel=tcg firmware=BIOS boot_timeout='+str(BOOT_TIMEOUT),flush=True)
    (evidence/'architecture.txt').write_text('runner='+platform.machine()+' guest=x86_64 accel=tcg firmware=BIOS timeout='+str(BOOT_TIMEOUT)+'\n'+subprocess.check_output(['qemu-system-x86_64','--version'],text=True))
    bootpart=table['partitions'][0]; bootimg=p/'boot-partition.img'
    run('dd',f'if={image}',f'of={bootimg}',f'bs={sector}',f'skip={bootpart["start"]}',f'count={bootpart["size"]}','status=none')
    with (evidence/'grub-config-offline.txt').open('w') as out:
        for cfg in ('/boot/grub/grub.cfg','/grub/grub.cfg'):
            print('debugfs cat '+cfg,file=out,flush=True)
            subprocess.run(['debugfs','-R','cat '+cfg,bootimg],stdout=out,stderr=subprocess.STDOUT,check=False)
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
        return pexpect.spawn('qemu-system-x86_64',([] if WARM else ['-no-reboot'])+['-D',str(reset_log),'-d','cpu_reset','-machine',machine,'-accel','tcg,thread=single','-m','512','-smp','1','-nic','none','-display','none','-serial','stdio','-monitor','none','-qmp',f'unix:{qmp_path},server=on,wait=off','-drive',f'file={image},format=raw,if=virtio'],encoding='utf-8',codec_errors='replace',timeout=BOOT_TIMEOUT)
    q=boot()
    serial=None
    def phase(name):
        global serial
        q.logfile_read=None
        if serial is not None: serial.close()
        serial=(evidence/(name+'-serial.log')).open('w',encoding='utf-8',buffering=1)
        q.logfile_read=serial
        print('LAB serial phase:',name,flush=True)
    phase('01-first-boot')
    def console():
        q.expect('Please press Enter to activate this console')
        q.sendline('')
        q.expect(r'root@[^:\r\n]+:[^\r\n]*# ')
        # The first ash prompt may appear while boot messages are still
        # arriving. Prove command input works before the boot-ID assertion.
        # Retries apply only to this read-only synchronization probe.
        for attempt in range(6):
            q.sendline('printf "\\nNF_%s\\n" CONSOLE_READY')
            if q.expect([r'\r*\nNF_CONSOLE_READY\r*\n',pexpect.TIMEOUT],timeout=10)==0:
                return
        print('Console synchronization last fragment:',q.before[-1600:],flush=True)
        raise RuntimeError('guest console did not accept synchronization probe')
    def command(cmd):
        # Echoed command cannot match the split sentinel until execution completes.
        q.sendline(cmd+'; rc=$?; printf "\\nNF_%s:%s\\n" DONE "$rc"')
        q.expect(r'NF_DONE:(\d+)')
        if cmd=='sh /root/netflow-lab.sh reboot-check' or cmd.endswith('sh /root/netflow-lab.sh setup') or cmd=='sh /root/netflow-lab.sh prepare-reboot' or cmd.startswith('sh /root/stack-guest.sh '):
            # Guest measurements are fixed read-only categories; no secrets.
            for line in q.before.splitlines():
                if line.startswith(('PASS:','MEASURE:', 'MemTotal:', 'MemAvailable:', 'MemFree:', 'Filesystem', '/dev/')) or __import__('re').fullmatch(r'\d+ \d+',line.strip()):
                    print(line,flush=True)
        if q.match.group(1)!='0':
            # Fixed diagnostics only; guest fixture credentials never printed.
            print(q.before[-2400:])
            raise RuntimeError('guest assertion failed')
    def guest_evidence():
        # Fixed read-only commands on synthetic guest only; output is in serial log.
        command('echo NF_CMDLINE; cat /proc/cmdline; echo NF_PARTITIONS; cat /proc/partitions; echo NF_BLKID; blkid || true; echo NF_MOUNTS; cat /proc/mounts; echo NF_GRUB; for f in /boot/grub/grub.cfg /boot/boot/grub/grub.cfg; do if [ -r "$f" ]; then cat "$f"; fi; done; true')
    def boot_id():
        q.sendline('printf "\\nNF_%s:%s\\n" BOOT_ID "$(cat /proc/sys/kernel/random/boot_id)"')
        q.expect(r'\r*\nNF_BOOT_ID:([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\r*\n')
        return q.match.group(1)
    try:
        console()
        command('for i in $(seq 1 45); do if ubus call system board >/dev/null 2>&1 && nft list table inet fw4 >/dev/null 2>&1; then break; fi; sleep 1; done; ubus call system board >/dev/null && nft list table inet fw4 >/dev/null && sleep 3')
        first_boot=boot_id()
        guest_evidence()
        command('tar -xzf /root/netflow-lab.tar.gz -C / && sh /root/netflow-lab.sh setup')
        print('PASS: actual QEMU OpenWrt native procd web restart and fw4 reload',flush=True)
        command('sh /root/netflow-lab.sh prepare-reboot')
        guest_evidence()
        if WARM:
            phase('02-warm-reboot')
            # Keep the same QEMU process and require a new guest boot sequence.
            q.sendline('sync; reboot')
            console()
        else:
            q.sendline('sync; poweroff')
            q.expect(pexpect.EOF,timeout=90)
            q.close()
            q=boot()
            phase('02-cold-reboot')
            console()
        command('for i in $(seq 1 45); do if ubus call system board >/dev/null 2>&1 && nft list table inet fw4 >/dev/null 2>&1; then break; fi; sleep 1; done; ubus call system board >/dev/null && nft list table inet fw4 >/dev/null && sleep 3')
        guest_evidence()
        if boot_id()==first_boot:raise RuntimeError('guest kernel did not reboot')
        command('sh /root/netflow-lab.sh reboot-check')
        print('PASS: actual QEMU '+('warm reboot' if WARM else 'cold boot')+' preserved device identity and restored native web service',flush=True)
        if STACK:
            command('sh /root/stack-guest.sh setup')
            before_stack_boot=boot_id()
            guest_evidence()
            phase('03-integrated-warm-reboot')
            q.sendline('sync; reboot')
            console()
            command('for i in $(seq 1 45); do if ubus call system board >/dev/null 2>&1 && nft list table inet fw4 >/dev/null 2>&1; then break; fi; sleep 1; done; ubus call system board >/dev/null && nft list table inet fw4 >/dev/null')
            guest_evidence()
            if boot_id()==before_stack_boot:raise RuntimeError('integrated guest did not reboot')
            command('sh /root/stack-guest.sh check')
            print('PASS: actual integrated native musl openNDS/procd/fw4/uhttpd boot and restart',flush=True)
    except pexpect.TIMEOUT:
        print('QEMU console timeout; machine:',machine,'last console fragment:',q.before[-1600:])
        if reset_log.exists():
            with reset_log.open('rb') as debug:
                debug.seek(max(0,reset_log.stat().st_size-4096))
                print('QEMU reset diagnostics:',debug.read(4096).decode('utf-8','replace'),flush=True)
        capture=io.StringIO()
        with contextlib.redirect_stdout(capture): qmp_report(qmp_path)
        print(capture.getvalue(),end='',flush=True)
        (evidence/'qmp-timeout.txt').write_text(capture.getvalue())
        raise
    finally:
        q.close(force=True)
        if serial is not None: serial.close()
        if reset_log.exists(): shutil.copyfile(reset_log,evidence/'qemu-reset.log')
        with (evidence/'partition-after.json').open('w') as out:
            subprocess.run(['sfdisk','--json',image],stdout=out,stderr=subprocess.STDOUT,check=False)
