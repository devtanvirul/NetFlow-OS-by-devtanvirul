"""Read-only BIOS boot image inspector; fixed summaries only."""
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

STOCK = 'openwrt-25.12.6-x86-64-generic-ext4-combined.img.gz'
PIN = 'f8538784d0288b4133a99ac2a68443e4922ffde6343e80df56a5882364b9d499'

def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()

def root_ids(config, signature):
    # GRUB's "set root" is independent of the Linux root= argument.
    pattern = re.compile(rb'(?m)^[ \t]*linux(?:efi|16)?[ \t]+[^\r\n]*')
    lines = pattern.findall(config)
    if len(lines) != 2:
        raise ValueError('kernel entry count')
    def normalize(match):
        line = match.group()
        if not re.match(rb'^[ \t]*linux[ \t]+/boot/vmlinuz[ \t]+', line):
            raise ValueError('kernel entry format')
        values = re.findall(rb'(?<!\S)root=([^\s]+)', line)
        if len(values) != 1 or values[0].lower() != b'partuuid='+signature:
            raise ValueError('root PARTUUID')
        return re.sub(rb'(?<!\S)root=PARTUUID=[0-9a-fA-F]{8}-02(?=\s|$)',
                      b'root=PARTUUID=<root-partuuid>', line)
    return pattern.sub(normalize, config)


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


def self_test():
    config=(b"set root='(hd0,msdos1)'\nmenuentry \"OpenWrt\" {\n"
            b"\tlinux /boot/vmlinuz root=PARTUUID=12345678-02 rootwait\n}\n"
            b"menuentry \"OpenWrt (failsafe)\" {\n"
            b"\tlinux /boot/vmlinuz failsafe=true root=PARTUUID=12345678-02 rootwait\n}\n")
    expected=config.replace(b'12345678-02',b'<root-partuuid>')
    if root_ids(config,b'12345678-02')!=expected:
        raise ValueError('normalization fixture')
    for bad in (config.replace(b'12345678-02',b'12345678-01'),
                config.replace(b'12345678-02',b'87654321-02'),
                config.replace(b'root=PARTUUID=12345678-02',b'root=/dev/sda2'),
                config.replace(b' rootwait',b' root=/dev/sda2 rootwait',1),
                config.replace(b' root=PARTUUID=12345678-02',b'',1),
                config.replace(b'linux /boot/vmlinuz',b'linuxefi /boot/vmlinuz',1)):
        try:
            root_ids(bad,b'12345678-02')
        except ValueError:
            pass
        else:
            raise ValueError('negative root fixture')
    print('PASS GRUB/Linux root separation and negative fixtures',flush=True)


def stock_preflight(source):
    self_test()
    if source.name!=STOCK or digest(source)!=PIN:
        raise ValueError('source integrity')
    with tempfile.TemporaryDirectory(prefix='nf-stock-inspect-') as tmp:
        p=pathlib.Path(tmp)
        disk=p/'disk.raw'
        with gzip.open(source,'rb') as src,disk.open('wb') as dst:
            shutil.copyfileobj(src,dst)
        inspect(disk,p)
    print('PASS signed stock offline boot inspection',flush=True)


if __name__=='__main__':
    try:
        stock_preflight(pathlib.Path(sys.argv[1]))
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as exc:
        categories={'partition geometry','partition bounds','MBR','short partition',
                    'boot file missing','GRUB config size','root PARTUUID',
                    'kernel entry count','kernel entry format','source integrity',
                    'normalization fixture','negative root fixture'}
        label=str(exc) if isinstance(exc,ValueError) and str(exc) in categories else 'tool or data error'
        print('FAIL stock inspection: '+label,flush=True)
        raise SystemExit(1)
