"""Only synthetic namespace; never on target or shared host network."""
import json
import os
import subprocess
import sys
assert os.geteuid()==0 and os.stat('/proc/self/ns/net').st_ino!=os.stat('/proc/1/ns/net').st_ino
def run(*a):
    return subprocess.check_output(a,timeout=15)
assert {x['ifname'] for x in json.loads(run('ip','-j','link','show'))}=={'lo'}
assert not json.loads(run('nft','-j','list','ruleset'))['nftables'][1:]
run('ip','link','add','pppoe-wan','type','dummy')
run('ip','link','set','pppoe-wan','up')
print(run(sys.argv[1]).decode(),end='')
