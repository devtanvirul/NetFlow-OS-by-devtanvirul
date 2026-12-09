"""Actual installed tx guard parser, disposable network namespace only."""
import copy
import ctypes
import json
import os
from pathlib import Path
import subprocess
import sys

assert os.geteuid()==0 and os.stat('/proc/self/ns/net').st_ino!=os.stat('/proc/1/ns/net').st_ino
def run(*args,**kwargs):
    return subprocess.check_output(args,timeout=8,**kwargs)
assert {x['ifname'] for x in json.loads(run('ip','-j','link','show'))}=={'lo'}
assert not json.loads(run('nft','-j','list','ruleset'))['nftables'][1:]
lib=ctypes.CDLL(sys.argv[1])
guard=lib.nf_tx_guard_policy_parse
fw4=lib.nf_fw4_policy_parse
for fn in (guard,fw4):
    fn.argtypes=[ctypes.c_char_p,ctypes.c_size_t]
    fn.restype=ctypes.c_int
def probe(fn,obj):
    raw=json.dumps(obj).encode()
    return fn(raw,len(raw))
def read():
    return json.loads(run('nft','-j','list','ruleset'))
# Extract exact installed transaction guard close batch, never run its
# release-marker script or touch real host paths.
script=Path('integration/openwrt/netflow-tx-guard.sh').read_text()
batch=script.split("<<'NFT'\n",1)[1].split('\nNFT\n',1)[0]+'\n'
assert not probe(guard,read())
run('nft','-f','-',input=batch.encode())
base=read()
assert probe(guard,base)==1
assert not probe(fw4,base)
root=Path('integration/openwrt/fw4')
policy='table inet fw4 {\n'+(root/'table-pre/90-netflow.nft').read_text()
for chain in ('input','forward'):
    policy+='\nchain '+chain+' { type filter hook '+chain+' priority 0; policy drop;\n'
    policy+=(root/('chain-pre/'+chain+'/90-netflow.nft')).read_text()+'\n}\n'
run('nft','-f','-',input=(policy+'}\n').encode())
base=read()
assert probe(guard,base)==1 and probe(fw4,base)==1
for family in ('inet','bridge'):
    table='nf_tx_guard' if family=='inet' else 'nf_tx_guard_l2'
    rules=[i for i,x in enumerate(base['nftables']) if 'rule' in x and x['rule']['table']==table]
    assert len(rules)==2
    for index in rules:
        bad=copy.deepcopy(base)
        bad['nftables'].pop(index)
        assert not probe(guard,bad)
    bad=copy.deepcopy(base)
    bad['nftables'][rules[0]]['rule']['expr'][-1]={'accept':None}
    assert not probe(guard,bad)
    bad=copy.deepcopy(base)
    next(x['chain'] for x in bad['nftables'] if 'chain' in x and x['chain']['table']==table)['prio']=-19
    assert not probe(guard,bad)
    bad=copy.deepcopy(base)
    bad['nftables'][rules[0]]['rule']['expr'][1]['counter']={'packets':9,'bytes':100}
    assert probe(guard,bad)==1
run('nft','insert','rule','inet','nf_tx_guard','forward','accept')
assert not probe(guard,read())
run('nft','-f','-',input=batch.encode())
assert probe(guard,read())==1
run('nft','add','element','inet','fw4','nf_alive','{','"br-subscriber"','timeout','60s','}')
assert probe(guard,read())==1 and not probe(fw4,read())
print('PASS: installed guard exact L3/L2 rules, counters, missing/preceding accept and priority rejection; simultaneous fw4 empty heartbeat required for recovery health')
