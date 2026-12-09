"""Actual native nft JSON readback; all writes confined to disposable netns."""
import ctypes
import json
import os
import subprocess
import sys
import copy
if os.geteuid()!=0 or os.stat('/proc/self/ns/net').st_ino==os.stat('/proc/1/ns/net').st_ino:
    raise SystemExit('requires isolated namespace')
def run(*args):
    return subprocess.check_output(args,timeout=10)
assert {x['ifname'] for x in json.loads(run('ip','-j','link','show'))}=={'lo'}
assert not json.loads(run('ip','-j','-4','route','show','table','main'))
def read():
    return json.loads(run('nft','-j','list','ruleset'))
assert not read()['nftables'][1:]
class Inventory(ctypes.Structure):
    _fields_=[('nds_present',ctypes.c_int)]
parse=ctypes.CDLL(sys.argv[1]).nf_nft_guard_parse
parse.argtypes=[ctypes.c_char_p,ctypes.c_size_t,ctypes.POINTER(Inventory)]
parse.restype=ctypes.c_int
def probe(obj):
    data=json.dumps(obj).encode() if isinstance(obj,dict) else obj
    out=Inventory(99)
    ok=parse(data,len(data),ctypes.byref(out))
    return ok,out.nds_present
assert probe(read())==(0,0)
run('nft','-f','qa-review/topology-quarantine.nft')
base=read()
assert probe(base)==(1,0)
run('nft','add','table','inet','nds_filter')
assert probe(read())==(1,1)
run('nft','add','rule','inet','nf_topology_guard','forward','accept')
assert probe(read())==(0,0)
run('nft','-f','qa-review/topology-quarantine.nft')
assert probe(read())==(1,1)
run('nft','delete','table','bridge','nf_topology_guard_l2')
assert probe(read())==(0,0)
for field,value in [('policy','accept'),('prio',-29),('hook','input')]:
    bad=copy.deepcopy(base)
    next(x['chain'] for x in bad['nftables'] if 'chain' in x)[field]=value
    assert probe(bad)==(0,0)
bad=copy.deepcopy(base)
bad['nftables'].append({'flowtable':{'family':'inet','table':'fw4','name':'f'}})
assert probe(bad)==(0,0)
bad=copy.deepcopy(base)
next(x['table'] for x in bad['nftables'] if 'table' in x)['flags']=['dormant']
assert probe(bad)==(0,0)
data=json.dumps(base).encode()
assert probe(data.replace(b'"policy": "drop"',b'"policy": "accept", "policy": "drop"',1))==(0,0)
assert probe(data[:-1])==(0,0)
print('PASS: actual quarantine ruleset readback, openNDS table inventory, unsafe rules, missing chain, dormant guard and flowtable rejection')
