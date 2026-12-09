"""Validate actual approved include readback in a disposable network namespace."""
import copy
import ctypes
import json
import os
from pathlib import Path
import subprocess
import sys
if os.geteuid()!=0 or os.stat('/proc/self/ns/net').st_ino==os.stat('/proc/1/ns/net').st_ino:
    raise SystemExit('requires isolated network namespace')
def run(*args, **kw):
    return subprocess.check_output(args,timeout=10,**kw)
assert {x['ifname'] for x in json.loads(run('ip','-j','link','show'))}=={'lo'}
assert not json.loads(run('ip','-j','-4','route','show','table','main'))
def read():
    return json.loads(run('nft','-j','list','ruleset'))
assert not read()['nftables'][1:]
parse=ctypes.CDLL(sys.argv[1]).nf_fw4_policy_parse
parse.argtypes=[ctypes.c_char_p,ctypes.c_size_t]
parse.restype=ctypes.c_int
def probe(obj):
    data=json.dumps(obj).encode() if isinstance(obj,dict) else obj
    return parse(data,len(data))
root=Path('integration/openwrt/fw4')
def include(path):
    return (root/path).read_text()
batch='table inet fw4 {\n'+include('table-pre/90-netflow.nft')+'\n'
for chain in ('input','forward'):
    batch+='chain '+chain+' { type filter hook '+chain+' priority 0; policy drop;\n'
    batch+=include('chain-pre/'+chain+'/90-netflow.nft')+'\nct state established,related accept\n}\n'
batch+='}\n'
assert not probe(read())
run('nft','-f','-',input=batch.encode())
base=read()
if probe(base)!=1:
    # Synthetic fixture only; expose structure for diagnosing native encoding.
    print(json.dumps(base),flush=True)
    raise AssertionError('approved native include readback rejected')
print('PASS: actual approved fw4 include readback with ordered input/forward prefixes',flush=True)
run('nft','insert','rule','inet','fw4','input','accept')
assert not probe(read())
run('nft','delete','table','inet','fw4')
run('nft','-f','-',input=batch.encode())
run('nft','add','element','inet','fw4','nf_alive','{','"br-subscriber"','timeout','5s','}')
assert not probe(read())
for key,value in [('prio',-1),('hook','output')]:
    bad=copy.deepcopy(base)
    next(x['chain'] for x in bad['nftables'] if 'chain' in x)[key]=value
    assert not probe(bad)
bad=copy.deepcopy(base)
rules=[i for i,x in enumerate(bad['nftables']) if 'rule' in x and x['rule']['chain']=='input']
bad['nftables'][rules[0]],bad['nftables'][rules[1]]=bad['nftables'][rules[1]],bad['nftables'][rules[0]]
assert not probe(bad)
bad=copy.deepcopy(base)
bad['nftables'].pop(rules[0])
assert not probe(bad)
bad=copy.deepcopy(base)
next(x['set'] for x in bad['nftables'] if 'set' in x)['flags']=[]
assert not probe(bad)
bad=copy.deepcopy(base)
bad['nftables'].append({'flowtable':{'family':'inet','table':'fw4','name':'unsafe'}})
assert not probe(bad)
assert not probe(json.dumps(base).encode()[:-1])
print('PASS: preceding accept, reordered/missing rule, populated heartbeat, wrong hook/priority, missing timeout and flowtable rejection')

# Every new IPv6 boundary rule must be present and ahead of the stock policy.
forward=[i for i,x in enumerate(base['nftables']) if 'rule' in x and x['rule']['chain']=='forward']
assert len(forward)==7  # six candidate rules plus established/related
for i in forward[:4]:
    bad=copy.deepcopy(base)
    bad['nftables'].pop(i)
    assert not probe(bad)
bad=copy.deepcopy(base)
bad['nftables'][forward[0]],bad['nftables'][forward[1]]=bad['nftables'][forward[1]],bad['nftables'][forward[0]]
assert not probe(bad)
print('PASS: mandatory ordered IPv6 boundary rules')
