"""Real guard script (only fixed state path rebased), nft and SQLite.
Never accesses installed state or production paths. Fresh network namespace."""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
assert os.geteuid()==0 and os.stat('/proc/self/ns/net').st_ino!=os.stat('/proc/1/ns/net').st_ino
def run(*args,**kw):
    return subprocess.check_output(args,timeout=45,**kw)
assert {x['ifname'] for x in json.loads(run('ip','-j','link','show'))}=={'lo'}
assert not json.loads(run('nft','-j','list','ruleset'))['nftables'][1:]
root=Path('integration/openwrt/fw4')
batch='table inet fw4 {\n'+(root/'table-pre/90-netflow.nft').read_text()
for chain in ('input','forward'):
    batch+='\nchain '+chain+' { type filter hook '+chain+' priority 0; policy drop;\n'+(root/('chain-pre/'+chain+'/90-netflow.nft')).read_text()+'\n}\n'
run('nft','-f','-',input=(batch+'}\n').encode())
script=Path('integration/openwrt/netflow-tx-guard.sh').read_text()
script=script.replace('/etc/netflow/uci-journal','journal').replace('/etc/netflow/release-enabled','release-enabled')
assert '/etc/netflow' not in script
with tempfile.TemporaryDirectory(prefix='nf-guard-script-') as tmp:
    path=Path(tmp)/'guard.sh'
    path.write_text(script)
    path.chmod(0o700)
    print(run(sys.argv[1],str(path)).decode(),end='')
# The final unsafe marker scenario must leave the real guards installed.
obj=json.loads(run('nft','-j','list','tables'))
names={(x['table']['family'],x['table']['name']) for x in obj['nftables'] if 'table' in x}
assert {('inet','nf_tx_guard'),('bridge','nf_tx_guard_l2'),('inet','fw4')} <= names
print('PASS: failed terminal release leaves both actual transaction guards installed')
