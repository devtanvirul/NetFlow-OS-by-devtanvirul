"""Actual isolated nft heartbeat flush; no installed watchdog or live paths."""
import json
import os
import subprocess
from pathlib import Path
def run(*args,**kw):
    return subprocess.check_output(args,timeout=8,**kw)
assert os.geteuid()==0 and os.stat('/proc/self/ns/net').st_ino!=os.stat('/proc/1/ns/net').st_ino
assert {x['ifname'] for x in json.loads(run('ip','-j','link','show'))}=={'lo'}
assert not json.loads(run('nft','-j','list','ruleset'))['nftables'][1:]
src=Path('src/tx_watchdog.c').read_text()
assert 'execl("/usr/sbin/nft","nft","flush","set","inet","fw4","nf_alive",(char*)0);' in src
assert 'run_fixed("guard-check")&&run_fixed("clear-heartbeat")&&run_fixed("check")' in src
script=Path('integration/openwrt/netflow-tx-guard.sh').read_text()
batch=script.split("<<'NFT'\n",1)[1].split('\nNFT\n',1)[0]+'\n'
run('nft','-f','-',input=batch.encode())
run('nft','add','table','inet','fw4')
run('nft','-f','-',input=b'add set inet fw4 nf_alive { type ifname; flags timeout; }\n')
run('nft','add','element','inet','fw4','nf_alive','{','"br-subscriber"','timeout','60s','}')
def objects():
    return json.loads(run('nft','-j','list','ruleset'))['nftables']
assert any(x.get('set',{}).get('elem') for x in objects())
def guards():
    return [x for x in objects() if any(v.get('table',v.get('name')) in ('nf_tx_guard','nf_tx_guard_l2') for v in x.values())]
before=guards()
assert len(before)==8
run('nft','flush','set','inet','fw4','nf_alive')
assert not any(x.get('set',{}).get('elem') for x in objects())
assert guards()==before
print('PASS: actual nft heartbeat clear leaves both transaction guard tables and rules intact')
