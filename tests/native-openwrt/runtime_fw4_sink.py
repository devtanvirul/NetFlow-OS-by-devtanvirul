"""Actual fw4 runtime parser and actual grant sink in fresh namespace."""
import ctypes
import copy
import json
import os
import sys
import subprocess
from pathlib import Path
assert os.geteuid()==0 and os.stat('/proc/self/ns/net').st_ino!=os.stat('/proc/1/ns/net').st_ino
def run(*args,**kw):
    return subprocess.check_output(args,timeout=12,**kw)
assert {x['ifname'] for x in json.loads(run('ip','-j','link','show'))}=={'lo'}
assert not json.loads(run('nft','-j','list','ruleset'))['nftables'][1:]
lib=ctypes.CDLL(sys.argv[1])
for f in (lib.nf_fw4_policy_parse,lib.nf_fw4_runtime_policy_parse):
    f.argtypes=[ctypes.c_char_p,ctypes.c_size_t];f.restype=ctypes.c_int
def check(f,obj):
    raw=json.dumps(obj).encode()
    return f(raw,len(raw))
def read():
    return json.loads(run('nft','-j','list','table','inet','fw4'))
root=Path('integration/openwrt/fw4')
batch='table inet fw4 {\n'+(root/'table-pre/90-netflow.nft').read_text()
for chain in ('input','forward'):
    batch+='\nchain '+chain+' { type filter hook '+chain+' priority 0; policy drop;\n'+(root/('chain-pre/'+chain+'/90-netflow.nft')).read_text()+'\n}\n'
run('nft','-f','-',input=(batch+'}\n').encode())
run(sys.argv[2],'layout')
# Diagnose the actual encoding separately, before the combined sink.
# Output only synthetic fixture rules, never an installed router dump.
g=lib.nf_runtime_guard_policy_parse
g.argtypes=[ctypes.c_char_p,ctypes.c_size_t,ctypes.c_int,ctypes.c_char_p]
g.restype=ctypes.c_int
def guard_check(obj,l2):
    raw=json.dumps(obj).encode()
    return g(raw,len(raw),l2,b'wan')
l2=json.loads(run('nft','-j','list','table','bridge','nf_l2'))
l3=json.loads(run('nft','-j','list','chain','inet','nf_guard','forward'))
for obj,kind in ((l2,1),(l3,0)):
    if not guard_check(obj,kind):
        print('Synthetic rejected guard:',kind,json.dumps(obj),flush=True)
        raise AssertionError('native guard positive sample rejected')
# Keep exact state semantics: only invalid, only expected two return states.
for idx in (0,1,3):
    for op,value in (('!=','invalid'),('in',{'set':['invalid','new']}),('in','new')):
        bad=copy.deepcopy(l3)
        rule=[row['rule'] for row in bad['nftables'] if 'rule' in row][idx]
        ct=next(e['match'] for e in rule['expr'] if 'match' in e and 'ct' in e['match']['left'])
        ct['op']=op;ct['right']=value
        assert not guard_check(bad,0)
print('PASS: actual guard encoding and exact conntrack state negative controls',flush=True)
run(sys.argv[2],'allow')
obj=read()
assert check(lib.nf_fw4_runtime_policy_parse,obj) and not check(lib.nf_fw4_policy_parse,obj)
run(sys.argv[2],'allow')
run('nft','flush','set','inet','fw4','nf_alive')
run('nft','add','element','inet','fw4','nf_alive','{','"br-subscriber"','timeout','60s','}')
assert not check(lib.nf_fw4_runtime_policy_parse,read())
run(sys.argv[2],'deny')
run('nft','flush','set','inet','fw4','nf_alive')
run('nft','add','element','inet','fw4','nf_alive','{','"br-guest"','timeout','12s','}')
assert not check(lib.nf_fw4_runtime_policy_parse,read())
run(sys.argv[2],'deny')
run('nft','flush','set','inet','fw4','nf_alive')
run('nft','insert','rule','inet','fw4','forward','accept')
run(sys.argv[2],'deny')
assert not any(x.get('set',{}).get('elem') for x in read()['nftables'])
print('PASS: real runtime sink accepts exact fw4 prefix with bounded heartbeat, rejects excessive timeout/wrong interface/preceding accept without publishing heartbeat')

# Restore exact fw4 after preceding-accept test. Exercise new affected
# runtime guard checks using the actual renderer and sink.
run('nft','delete','table','inet','fw4')
run('nft','-f','-',input=(batch+'}\n').encode())
run(sys.argv[2],'layout')
run(sys.argv[2],'allow')
def heartbeat_empty():
    return not any(x.get('set',{}).get('elem') for x in read()['nftables'])
def deny_after_clear():
    run('nft','flush','set','inet','fw4','nf_alive')
    run(sys.argv[2],'deny')
    assert heartbeat_empty()
run('nft','delete','table','bridge','nf_l2')
deny_after_clear()
run(sys.argv[2],'layout')
run('nft','insert','rule','bridge','nf_l2','forward','accept')
deny_after_clear()
run(sys.argv[2],'layout')
run('nft','insert','rule','inet','nf_guard','forward','accept')
deny_after_clear()
run(sys.argv[2],'layout')
run('nft','flush','chain','inet','nf_guard','forward')
deny_after_clear()
run(sys.argv[2],'layout')
run(sys.argv[2],'allow')
print('PASS: exact runtime L2 and L3 forward samples; missing/modified guards block actual heartbeat publication')
