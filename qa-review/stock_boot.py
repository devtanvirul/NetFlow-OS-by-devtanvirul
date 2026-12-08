"""Stock BIOS control only; no candidate build, no raw diagnostic export."""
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
import urllib.request

NAME = 'openwrt-25.12.6-x86-64-generic-ext4-combined.img.gz'
SHA = 'f8538784d0288b4133a99ac2a68443e4922ffde6343e80df56a5882364b9d499'
URL = 'https://downloads.openwrt.org/releases/25.12.6/targets/x86/64/' + NAME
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

def sample(path):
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
        # region observed in the failing x86 lab; raw disassembly stays local.
        disasm=None
        if (pc and pc[1]=='EIP' and cr0 and int(cr0[1],16)&0x80000001==1
            and re.search(r'(?mi)^CS[ \t]*=[0-9a-f]{4}[ \t]+00000000[ \t]+ffffffff[ \t]+[0-9a-f]{8}[^\n]*\bCS32\b',reg)
            and 0x01000000 <= int(pc[2],16) <= 0x04000000-256):
            disasm=cmd('human-monitor-command', {'command-line':'x/10i $eip'})
        return {'status':state if state in ('running','paused','shutdown','prelaunch') else 'other',
                'pc':pc[1]+'='+pc[2].lower() if pc else 'unavailable',
                'cr0':cr0[1].lower() if cr0 else 'unavailable',
                'disassembly_sha256':hashlib.sha256(disasm.encode()).hexdigest() if isinstance(disasm,str) and disasm.strip() else None}

def series(path, label, origin):
    for i in range(COUNT):
        due=origin+i*SPAN/(COUNT-1)
        time.sleep(max(0,due-time.monotonic()))
        try:
            data=sample(path)
        except (OSError,ValueError,TimeoutError,TypeError,AttributeError):
            data={'status':'sample-unavailable'}
        # Constructed allowlist, no arbitrary QMP/guest strings.
        print(json.dumps({'phase':label,'sample':i+1,'seconds':round(time.monotonic()-origin,3),**data}),flush=True)

class Console:
    def __init__(self,s):
        self.s=s
        self.buf=b''
    def expect(self,pattern,deadline):
        while True:
            match=re.search(pattern,self.buf)
            if match:
                self.buf=self.buf[match.end():]
                return match
            if time.monotonic()>=deadline:
                raise TimeoutError('console deadline')
            self.s.settimeout(min(1,max(.01,deadline-time.monotonic())))
            try:
                chunk=self.s.recv(4096)
            except socket.timeout:
                continue
            if not chunk:
                raise EOFError('serial closed')
            self.buf=(self.buf+chunk)[-65536:]
    def boot_id(self,start):
        end=start+LIMIT
        self.expect(rb'Please press Enter to activate this console',end)
        self.s.sendall(b'\r')
        self.expect(rb'root@[^:\r\n]+:[^\r\n]*# ',end)
        self.s.sendall(b'printf "\\nNF_%s:%s\\n" BOOT_ID "$(cat /proc/sys/kernel/random/boot_id)"\r')
        match=self.expect(rb'\r*\nNF_BOOT_ID:([0-9a-f-]{36})\r*\n',end)
        return match[1]

def main():
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='nf-stock-') as tmp:
        p=pathlib.Path(tmp)
        source=p/'stock.gz'; disk=p/'disk.raw'
        with urllib.request.urlopen(URL,timeout=60) as src, source.open('wb') as dst:
            shutil.copyfileobj(src,dst)
        actual=hashlib.file_digest(source.open('rb'),'sha256').hexdigest()
        if actual!=SHA:
            raise ValueError('stock checksum mismatch')
        print('PASS stock compressed SHA256 '+actual,flush=True)
        with gzip.open(source,'rb') as src,disk.open('wb') as dst:
            shutil.copyfileobj(src,dst)
        serial=p/'serial.sock'; qmp=p/'qmp.sock'
        args=['qemu-system-x86_64','-D',str(p/'reset.log'),'-d','cpu_reset,guest_errors',
              '-machine','pc','-accel','tcg,thread=single','-m','512','-smp','1',
              '-nic','none','-display','none','-serial',f'unix:{serial},server=on,wait=on',
              '-monitor','none','-qmp',f'unix:{qmp},server=on,wait=off',
              '-drive',f'file={disk},format=raw,if=virtio']
        print('QEMU '+json.dumps([arg.replace(tmp,'<TMP>') for arg in args]),flush=True)
        print('trigger=guest sync; reboot; same QEMU process; no snapshot/no-reboot',flush=True)
        with (p/'qemu.stderr').open('wb') as stderr:
            proc=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=stderr)
            worker=None
            try:
                with connect(serial,time.monotonic()+15) as sock:
                    console=Console(sock)
                    for phase in ('first','warm'):
                        start=time.monotonic()
                        if phase=='warm':
                            sock.sendall(b'sync; reboot\r')
                        worker=threading.Thread(target=series,args=(qmp,phase,start))
                        worker.start()
                        try:
                            ident=console.boot_id(start)
                        except (TimeoutError,EOFError):
                            print('FAIL '+phase+' console elapsed='+str(round(time.monotonic()-start,3)),flush=True)
                            worker.join()
                            series(qmp,phase+'-hang',time.monotonic())
                            return 1
                        print('PASS '+phase+' console elapsed='+str(round(time.monotonic()-start,3)),flush=True)
                        if phase=='first':
                            initial=ident
                        elif ident==initial or proc.poll() is not None:
                            print('FAIL warm boot identity/process',flush=True)
                            return 1
                        worker.join()
                    print('PASS stock same-process warm reboot; not integrated or target gate',flush=True)
                    return 0
            finally:
                if worker and worker.is_alive(): worker.join()
                if proc.poll() is None:
                    proc.terminate()
                    try: proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
                # Raw temporary files and sockets are destroyed. No upload.
if __name__=='__main__':
    try:
        raise SystemExit(main())
    except (OSError,ValueError,TimeoutError,EOFError,subprocess.SubprocessError):
        print('FAIL stock control setup/transport; raw details withheld',flush=True)
        raise SystemExit(1)
