"""Disposable namespace only; no live router or actual WiFi association."""
import ctypes
import json
import os
import subprocess
import sys
from pathlib import Path

def ip(*args):
    return subprocess.run(['/usr/sbin/ip',*args],check=True,capture_output=True,timeout=10).stdout

if os.geteuid()!=0 or os.stat('/proc/self/ns/net').st_ino==os.stat('/proc/1/ns/net').st_ino:
    raise SystemExit('requires isolated namespace')
if {d['ifname'] for d in json.loads(ip('-j','link','show'))}!={'lo'}:
    raise SystemExit('namespace not empty')
class Device(ctypes.Structure):
    _fields_=[('ip',ctypes.c_char*16),('mac',ctypes.c_char*18)]
collect=ctypes.CDLL(str(Path(sys.argv[1]).resolve())).nf_personal_inventory
collect.argtypes=[ctypes.POINTER(Device),ctypes.c_size_t,ctypes.POINTER(ctypes.c_size_t)]
collect.restype=ctypes.c_int
rows=(Device*253)()
count=ctypes.c_size_t(999)
assert collect(rows,253,ctypes.byref(count))==0 and count.value==999
for dev,addr in [('br-lan','192.168.1.1/24'),('br-subscriber','10.77.30.1/24'),('br-guest','10.77.31.1/24')]:
    ip('link','add',dev,'type','bridge')
    ip('address','add',addr,'dev',dev)
    ip('link','set',dev,'up')
def add(dev,addr,mac,state='reachable'):
    ip('neigh','replace',addr,'lladdr',mac,'nud',state,'dev',dev)
add('br-lan','192.168.1.50','02:00:00:00:00:50')
add('br-lan','192.168.1.10','02:00:00:00:00:10')
add('br-lan','192.168.1.11','02:00:00:00:00:11','stale')
add('br-lan','192.168.1.12','02:00:00:00:00:12','permanent')
add('br-lan','198.51.100.20','02:00:00:00:00:20')
add('br-subscriber','10.77.30.50','02:00:00:00:00:50')
add('br-guest','10.77.31.60','02:00:00:00:00:60')
assert collect(rows,253,ctypes.byref(count))==1
assert [(rows[i].ip,rows[i].mac) for i in range(count.value)]==[(b'192.168.1.10',b'02:00:00:00:00:10'),(b'192.168.1.50',b'02:00:00:00:00:50')]
before=bytes(rows)
assert collect(rows,1,ctypes.byref(count))==0 and count.value==2 and bytes(rows)==before
ip('link','set','br-lan','down')
assert collect(rows,253,ctypes.byref(count))==0 and count.value==2 and bytes(rows)==before
ip('link','set','br-lan','up')
ip('neigh','flush','dev','br-lan')
# Permanent entries are deliberately excluded; no reachable entries remain.
assert collect(rows,253,ctypes.byref(count))==1 and count.value==0
print('PASS: personal reachable neighbors only; subscriber/guest, stale, permanent, out-of-subnet excluded; capacity and unavailable atomicity; empty observation',flush=True)
