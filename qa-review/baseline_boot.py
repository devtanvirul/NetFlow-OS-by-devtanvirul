"""Read-only image comparison and one NIC-less baseline warm reboot."""
import gzip
import hashlib
import json
import pathlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import pexpect

STOCK = 'openwrt-25.12.6-x86-64-generic-ext4-combined.img.gz'
PIN = 'f8538784d0288b4133a99ac2a68443e4922ffde6343e80df56a5882364b9d499'
LIMIT = 240

def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()

def root_ids(config, signature):
    values = re.findall(rb'\broot=([^\s]+)', config)
    if not values or any(v.lower() != b'partuuid='+signature for v in values):
        raise ValueError('root PARTUUID')
    return re.sub(rb'(?<=root=PARTUUID=)[0-9a-fA-F]{8}-02(?=\s|$)', b'<root-partuuid>', config)

def inspect(disk, folder):
    table = json.loads(subprocess.check_output(['sfdisk','--json',disk],stderr=subprocess.DEVNULL))['partitiontable']
    parts=table['partitions']
    if table['label']!='dos' or table['sectorsize']!=512 or len(parts)!=2:
        raise ValueError('partition geometry')
    geometry=[]
    end=1
    for part in parts:
        start,size=part['start'],part['size']
        if start<end or size<=0 or (start+size)*512>disk.stat().st_size:
            raise ValueError('partition bounds')
        geometry.append((start,size,part['type'],part.get('bootable',False)))
        end=start+size
    with disk.open('rb') as src:
        mbr=src.read(512)
        if mbr[510:512]!=b'\x55\xaa':
            raise ValueError('MBR')
        signature=('%08x-02'%struct.unpack_from('<I',mbr,440)[0]).encode()
        src.seek(parts[0]['start']*512)
        boot=folder/'boot.ext4'
        with boot.open('wb') as out:
            remaining=parts[0]['size']*512
            while remaining:
                data=src.read(min(1048576,remaining))
                if not data: raise ValueError('short partition')
                out.write(data)
                remaining-=len(data)
    values=[]
    for name in ('/boot/vmlinuz','/boot/grub/grub.cfg','/boot/grub/core.img','/boot/grub/boot.img'):
        target=folder/pathlib.Path(name).name
        subprocess.run(['debugfs','-R',f'dump {name} {target}',boot],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        if not target.is_file() or not target.stat().st_size:
            raise ValueError('boot file missing')
        if name.endswith('grub.cfg'):
            config=target.read_bytes()
            if len(config)>65536: raise ValueError('GRUB config size')
            values.append(hashlib.sha256(root_ids(config,signature)).hexdigest())
        else:
            values.append(digest(target))
    return geometry,values

def boot_id(q, start):
    def expect(pattern):
        remaining=LIMIT-(time.monotonic()-start)
        if remaining<=0: raise TimeoutError('boot deadline')
        q.expect(pattern,timeout=remaining)
    expect(rb'Please press Enter to activate this console')
    q.sendline(b'')
    expect(rb'root@[^:\r\n]+:[^\r\n]*# ')
    q.sendline(b'printf "\\nNF_%s:%s\\n" BOOT_ID "$(cat /proc/sys/kernel/random/boot_id)"')
    expect(rb'\r*\nNF_BOOT_ID:([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\r*\n')
    return q.match.group(1)

def self_test():
    if root_ids(b'linux /boot/vmlinuz root=PARTUUID=12345678-02 rootwait',b'12345678-02')!=b'linux /boot/vmlinuz root=PARTUUID=<root-partuuid> rootwait':
        raise ValueError('normalization fixture')
    for bad in (b'root=PARTUUID=12345678-01',b'root=PARTUUID=87654321-02',b'root=/dev/sda2',b'root=PARTUUID=12345678-02 root=/dev/sda2'):
        try: root_ids(bad,b'12345678-02')
        except ValueError: pass
        else: raise ValueError('negative root fixture')
    print('PASS baseline comparison fixtures',flush=True)

def main(folder):
    self_test()
    stock=folder/STOCK
    baseline=folder/'baseline.img.gz'
    expected=(folder/'baseline.sha256').read_text().strip()
    if digest(stock)!=PIN or not re.fullmatch('[0-9a-f]{64}',expected) or digest(baseline)!=expected:
        raise ValueError('source integrity')
    with tempfile.TemporaryDirectory(prefix='nf-baseline-') as tmp:
        p=pathlib.Path(tmp)
        results=[]
        for name,source in (('stock',stock),('baseline',baseline)):
            d=p/name
            d.mkdir()
            disk=d/'disk.raw'
            with gzip.open(source,'rb') as src,disk.open('wb') as dst:
                shutil.copyfileobj(src,dst)
            results.append(inspect(disk,d))
            print('PASS '+name+' boot geometry and root PARTUUID',flush=True)
        for label,x,y in zip(('partition geometry','kernel bytes','normalized GRUB config','GRUB core bytes','GRUB boot bytes'),[results[0][0],*results[0][1]],[results[1][0],*results[1][1]]):
            print('Compare '+label+': '+('equal' if x==y else 'different'),flush=True)
        disk=p/'baseline'/'disk.raw'
        start=time.monotonic()
        q=pexpect.spawn('qemu-system-x86_64',['-machine','pc','-accel','tcg,thread=single','-m','512','-smp','1','-nic','none','-display','none','-serial','stdio','-monitor','none','-drive',f'file={disk},format=raw,if=virtio'],encoding=None,timeout=LIMIT)
        try:
            phase='first'
            first=boot_id(q,start)
            print('PASS baseline first boot',flush=True)
            phase='warm'
            start=time.monotonic()
            q.sendline(b'sync; reboot')
            second=boot_id(q,start)
            if first==second or not q.isalive():
                raise ValueError('boot identity')
            print('PASS baseline same-process warm reboot',flush=True)
        except (pexpect.TIMEOUT,pexpect.EOF,TimeoutError,ValueError):
            print('FAIL baseline '+phase+' boot',flush=True)
            return 1
        finally:
            q.close(force=True)
        if digest(baseline)!=expected:
            raise ValueError('source changed')
    return 0

if __name__=='__main__':
    try:
        if sys.argv[1:]==['--self-test']:
            self_test()
        else:
            raise SystemExit(main(pathlib.Path(sys.argv[1])))
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):
        print('FAIL baseline image inspection or setup',flush=True)
        raise SystemExit(1)
