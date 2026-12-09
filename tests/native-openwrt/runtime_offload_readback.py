"""Real staged-style runtime grant sink, global flowtable inventory in a fresh namespace."""
import ctypes
import json
import os
import subprocess
import sys
from pathlib import Path
assert os.geteuid()==0 and os.stat('/proc/self/ns/net').st_ino!=os.stat('/proc/1/ns/net').st_ino
def run(*args,**kw):
    return subprocess.check_output(args,timeout=15,**kw)
assert {x['ifname'] for x in json.loads(run('ip','-j','link','show'))}=={'lo'}
assert not json.loads(run('nft','-j','list','ruleset'))['nftables'][1:]
lib=ctypes.CDLL(sys.argv[1])
parse=lib.nf_runtime_no_flowtables_parse
parse.argtypes=[ctypes.c_char_p,ctypes.c_size_t]
parse.restype=ctypes.c_int
def check(raw):
    return parse(raw,len(raw))
def inventory():
    return run('nft','-j','list','flowtables')
def heartbeat_empty():
    obj=json.loads(run('nft','-j','list','table','inet','fw4'))
    return not any(x.get('set',{}).get('elem') for x in obj['nftables'])
root=Path('integration/openwrt/fw4')
batch='table inet fw4 {\n'+(root/'table-pre/90-netflow.nft').read_text()
for chain in ('input','forward'):
    batch+='\nchain '+chain+' { type filter hook '+chain+' priority 0; policy drop;\n'+(root/('chain-pre/'+chain+'/90-netflow.nft')).read_text()+'\n}\n'
run('nft','-f','-',input=(batch+'}\n').encode())
run(sys.argv[2],'layout')
raw=inventory()
assert check(raw),repr(raw)
for bad in (b'',b'{}',b'{"nftables":[]}',b'{"nftables":[{"metainfo":{"json_schema_version":1}},{"flowtable":{}}]}',b'{"nftables":[{"metainfo":{"json_schema_version":1,"json_schema_version":1}}]}',raw+b'{}'):
    assert not check(bad)
run(sys.argv[2],'allow')
run('ip','link','add','nf-ft0','type','veth','peer','name','nf-ft1')
run('ip','link','set','nf-ft0','up')
run('ip','link','set','nf-ft1','up')
for family in ('ip','ip6','inet'):
    run('nft','flush','set','inet','fw4','nf_alive')
    run('nft','add','table',family,'nf_unrelated')
    run('nft','-f','-',input=f'add flowtable {family} nf_unrelated fixture {{ hook ingress priority 0; devices = {{ nf-ft0 }}; }}\n'.encode())
    raw=inventory()
    assert not check(raw),f'global inventory missed {family}: {raw!r}'
    run(sys.argv[2],'deny')
    assert heartbeat_empty()
    run('nft','delete','table',family,'nf_unrelated')
    assert check(inventory())
    run(sys.argv[2],'allow')
print('PASS: real global IPv4/IPv6/inet flowtable rejection blocks heartbeat publication; restore permits normal sink')
