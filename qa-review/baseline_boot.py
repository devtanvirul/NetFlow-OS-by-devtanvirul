"""Read-only image comparison and one NIC-less baseline warm reboot."""
import gzip
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
import pexpect

from boot_inspect import STOCK, PIN, digest, inspect, self_test

LIMIT = 240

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
            try:
                results.append(inspect(disk,d))
            except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as exc:
                categories={'partition geometry','partition bounds','MBR','short partition',
                            'boot file missing','GRUB config size','root PARTUUID',
                            'kernel entry count','kernel entry format'}
                reason=str(exc) if isinstance(exc,ValueError) and str(exc) in categories else 'tool or data error'
                print('FAIL '+name+' inspection: '+reason,flush=True)
                return 1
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
