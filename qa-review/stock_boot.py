"""Stock BIOS control only; no candidate build or integrated log export."""
import gzip
import hashlib
import json
import os
import pathlib
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import sys
import pexpect
from pexpect.fdpexpect import fdspawn

NAME = 'openwrt-25.12.6-x86-64-generic-ext4-combined.img.gz'
SHA = 'f8538784d0288b4133a99ac2a68443e4922ffde6343e80df56a5882364b9d499'
VERSION = '25.12.6'
VARIANT = 'x86/64 generic-ext4-combined BIOS'
LIMIT = 240
COUNT = 20
SPAN = 60

def connect(path, deadline):
    while time.monotonic() < deadline:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(2)
        try:
            s.connect(str(path))
            return s
        except OSError:
            s.close()
            time.sleep(.05)
    raise TimeoutError('socket readiness')

INSTRUCTION_ADDR = 0x0293d01e

def parse_instruction_bytes(raw):
    values = []
    if not isinstance(raw, str):
        return None
    for line in raw.strip().splitlines():
        m = re.fullmatch(r'\s*(?:0x)?([0-9a-fA-F]+):\s+((?:0x[0-9a-fA-F]{2}\s*)+)', line)
        if not m or int(m[1], 16) != INSTRUCTION_ADDR + len(values):
            return None
        values.extend(re.findall(r'0x([0-9a-fA-F]{2})', m[2]))
        if len(values) > 15:
            return None
    return ''.join(values).lower() if len(values) == 15 else None

def sample(path, capture_bytes=True):
    with connect(path, time.monotonic()+2) as s, s.makefile('rb') as reader:
        def receive():
            line = reader.readline(32769)
            if not line or len(line)>32768:
                raise ValueError('QMP bounds')
            return json.loads(line)
        if 'QMP' not in receive():
            raise ValueError('QMP greeting')
        def cmd(name, args=None):
            data = {'execute': name, 'id': name}
            if args is not None:
                data['arguments'] = args
            s.sendall(json.dumps(data).encode()+b'\n')
            for _ in range(32):
                response = receive()
                if response.get('id') == name:
                    if 'return' not in response:
                        raise ValueError('QMP command')
                    return response['return']
            raise ValueError('QMP event bounds')
        cmd('qmp_capabilities')
        state=cmd('query-status').get('status')
        reg=cmd('human-monitor-command', {'command-line':'info registers'})
        pc=re.search(r'\b(RIP|EIP)=([0-9a-fA-F]{8,16})\b',reg)
        cr0=re.search(r'\bCR0=([0-9a-fA-F]{8,16})\b',reg)
        # Do not read arbitrary guest/MMIO memory. Only the flat early-boot
        # region observed in the failing x86 lab. This harness accepts only
        # the pinned unmodified stock image; full stock samples may be printed.
        disasm=None
        instruction_bytes=None
        if (pc and pc[1]=='EIP' and cr0 and int(cr0[1],16)&0x80000001==1
            and re.search(r'(?mi)^CS[ \t]*=[0-9a-f]{4}[ \t]+00000000[ \t]+ffffffff[ \t]+[0-9a-f]{8}[^\n]*\bCS32\b',reg)
            and 0x01000000 <= int(pc[2],16) <= 0x04000000-256):
            disasm=cmd('human-monitor-command', {'command-line':'x/10i $eip'})
            # Authenticated stock only: one exact 15-byte instruction window.
            # Never read candidate data, arbitrary addresses or MMIO.
            if (capture_bytes and state == 'running'
                    and int(pc[2], 16) == INSTRUCTION_ADDR
                    and isinstance(disasm, str)
                    and 'Asm output not supported' in disasm):
                try:
                    raw = cmd('human-monitor-command',
                              {'command-line':'xp/15bx 0x0293d01e'})
                    instruction_bytes = parse_instruction_bytes(raw)
                except (OSError, ValueError, TimeoutError):
                    instruction_bytes = None
        return {'status':state if state in ('running','paused','shutdown','prelaunch') else 'other',
                'pc':pc[1]+'='+pc[2].lower() if pc else 'unavailable',
                'cr0':cr0[1].lower() if cr0 else 'unavailable',
                'registers':reg,
                'disassembly':disasm,
                'instruction_bytes':instruction_bytes,
                'disassembly_note':None if disasm is not None else 'outside approved flat 32-bit early-boot RAM range'}

def series(path, label, origin):
    capture_bytes=True
    for i in range(COUNT):
        due=origin+i*SPAN/(COUNT-1)
        time.sleep(max(0,due-time.monotonic()))
        try:
            data=sample(path,capture_bytes)
        except (OSError,ValueError,TimeoutError,TypeError,AttributeError):
            data={'status':'sample-unavailable'}
        if data.get('instruction_bytes') is not None:
            capture_bytes=False
        # Full stock-only register/disassembly output; no guest disk/config dump.
        registers=data.pop('registers',None)
        disassembly=data.pop('disassembly',None)
        print(json.dumps({'phase':label,'sample':i+1,'seconds':round(time.monotonic()-origin,3),**data}),flush=True)
        if registers is not None:
            print('info registers:\n'+registers,flush=True)
        if disassembly is not None:
            print('x/10i $eip:\n'+disassembly,flush=True)

def boot_id(q,start):
    def expect(pattern):
        left=start+LIMIT-time.monotonic()
        if left<=0: raise TimeoutError('console deadline')
        q.expect(pattern,timeout=left)
    expect(rb'Please press Enter to activate this console')
    q.sendline(b'')
    expect(rb'root@[^:\r\n]+:[^\r\n]*# ')
    q.sendline(b'printf "\\nNF_%s:%s\\n" BOOT_ID "$(cat /proc/sys/kernel/random/boot_id)"')
    expect(rb'\r*\nNF_BOOT_ID:([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\r*\n')
    return q.match.group(1)

def main():
    os.umask(0o077)
    if len(sys.argv)!=4 or sys.argv[1] not in ('stdio','unix'):
        raise ValueError('usage: stock_boot.py stdio|unix verified-image.gz serial.log')
    transport=sys.argv[1]
    source=pathlib.Path(sys.argv[2])
    log=pathlib.Path(sys.argv[3])
    if source.name!=NAME: raise ValueError('wrong stock variant')
    with source.open('rb') as src:
        actual=hashlib.file_digest(src,'sha256').hexdigest()
    if actual!=SHA: raise ValueError('stock checksum mismatch')
    print('PASS stock '+VERSION+' '+VARIANT+' SHA256 '+actual,flush=True)
    with tempfile.TemporaryDirectory(prefix='nf-stock-') as tmp:
        p=pathlib.Path(tmp); disk=p/'disk.raw'
        with gzip.open(source,'rb') as src,disk.open('wb') as dst:
            shutil.copyfileobj(src,dst)
        serial=p/'serial.sock'; qmp=p/'qmp.sock'
        backend='stdio' if transport=='stdio' else f'unix:{serial},server=on,wait=on'
        args=['qemu-system-x86_64','-D',str(p/'reset.log'),'-d','cpu_reset,guest_errors',
              '-machine','pc','-accel','tcg,thread=single','-m','512','-smp','1',
              '-nic','none','-display','none','-serial',backend,'-monitor','none',
              '-qmp',f'unix:{qmp},server=on,wait=off','-drive',f'file={disk},format=raw,if=virtio']
        print('QEMU '+json.dumps([arg.replace(tmp,'<TMP>') for arg in args]),flush=True)
        print('trigger=guest sync; reboot; same QEMU process; no snapshot/no-reboot',flush=True)
        log.parent.mkdir(parents=True,exist_ok=True)
        with log.open('xb',buffering=0) as raw,(p/'qemu.stderr').open('wb') as stderr:
            proc=None; q=None; worker=None
            try:
                start=time.monotonic()
                if transport=='stdio':
                    # Match original pexpect.spawn / -serial stdio transport.
                    q=pexpect.spawn(args[0],args[1:],encoding=None,timeout=LIMIT)
                    alive=q.isalive
                else:
                    proc=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=stderr)
                    sock=connect(serial,start+15)
                    q=fdspawn(sock.detach(),encoding=None,timeout=LIMIT)
                    alive=lambda: proc.poll() is None
                q.logfile_read=raw
                for phase in ('first','warm'):
                    if phase=='warm':
                        start=time.monotonic()
                        q.sendline(b'sync; reboot')
                    worker=threading.Thread(target=series,args=(qmp,phase,start))
                    worker.start()
                    try:
                        ident=boot_id(q,start)
                    except (TimeoutError,pexpect.TIMEOUT,pexpect.EOF):
                        print('FAIL '+phase+' console elapsed='+str(round(time.monotonic()-start,3)),flush=True)
                        worker.join()
                        series(qmp,phase+'-hang',time.monotonic())
                        return 1
                    print('PASS '+phase+' console elapsed='+str(round(time.monotonic()-start,3)),flush=True)
                    if phase=='first': initial=ident
                    elif ident==initial or not alive():
                        print('FAIL warm boot identity/process',flush=True)
                        return 1
                    worker.join()
                print('PASS stock same-process warm reboot; not integrated or target gate',flush=True)
                return 0
            finally:
                if worker and worker.is_alive(): worker.join()
                if q is not None:
                    if transport=='stdio': q.close(force=True)
                    else: q.close()
                if proc is not None and proc.poll() is None:
                    proc.terminate()
                    try: proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
                # Only stock serial is retained, never reset files, disk or QMP.
if __name__=='__main__':
    try:
        raise SystemExit(main())
    except (OSError,ValueError,TimeoutError,EOFError,subprocess.SubprocessError):
        print('FAIL stock control setup/transport',flush=True)
        raise SystemExit(1)
