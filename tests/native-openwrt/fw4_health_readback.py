"""Exercise actual fixed native nft readback in a disposable namespace."""
import ctypes
import json
import os
from pathlib import Path
import subprocess
import sys
import time
if os.geteuid()!=0 or os.stat('/proc/self/ns/net').st_ino==os.stat('/proc/1/ns/net').st_ino:
    raise SystemExit('requires isolated network namespace')
def run(*args, **kw):
    return subprocess.check_output(args,timeout=10,**kw)
assert {x['ifname'] for x in json.loads(run('ip','-j','link','show'))}=={'lo'}
assert not json.loads(run('ip','-j','-4','route','show','table','main'))
assert not json.loads(run('nft','-j','list','ruleset'))['nftables'][1:]
observe=ctypes.CDLL(sys.argv[1]).nf_native_fw4_postreload_observe
observe.argtypes=[ctypes.c_int64]
observe.restype=ctypes.c_int
def probe():
    return observe(time.monotonic_ns()//1000000+2000)
root=Path('integration/openwrt/fw4')
batch='table inet fw4 {\n'+(root/'table-pre/90-netflow.nft').read_text()+'\n'
for chain in ('input','forward'):
    batch+='chain '+chain+' { type filter hook '+chain+' priority 0; policy drop;\n'
    batch+=(root/('chain-pre/'+chain+'/90-netflow.nft')).read_text()+'\n}\n'
batch+='}\n'
assert not probe()
run('nft','-f','qa-review/topology-quarantine.nft')
assert not probe()
run('nft','-f','-',input=batch.encode())
assert probe()==1
assert not observe(0)
run('nft','delete','table','bridge','nf_topology_guard_l2')
assert not probe()
run('nft','-f','qa-review/topology-quarantine.nft')
assert probe()==1
run('nft','insert','rule','inet','fw4','input','accept')
assert not probe()
print('PASS: actual fixed native readback requires both exact fw4 and quarantine in one snapshot')
