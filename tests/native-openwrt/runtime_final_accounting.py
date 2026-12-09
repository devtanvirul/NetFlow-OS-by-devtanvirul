"""Actual runtime shutdown accounting in fresh disposable network namespace."""
import json
import os
import subprocess
import sys
assert os.geteuid()==0 and os.stat('/proc/self/ns/net').st_ino!=os.stat('/proc/1/ns/net').st_ino
def run(*a):
    return subprocess.check_output(a,timeout=25)
assert {x['ifname'] for x in json.loads(run('ip','-j','link','show'))}=={'lo'}
assert not json.loads(run('nft','-j','list','ruleset'))['nftables'][1:]
print(run(sys.argv[1]).decode(),end='')
