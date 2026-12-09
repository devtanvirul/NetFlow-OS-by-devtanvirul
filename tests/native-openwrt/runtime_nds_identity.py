"""Actual kernel process identity and nft inventory with synthetic private config.
The test executable uses sleep as the pinned identity; no actual openNDS starts.
Run only in a fresh isolated namespace."""
import os
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path
assert os.geteuid()==0 and os.stat('/proc/self/ns/net').st_ino!=os.stat('/proc/1/ns/net').st_ino
def run(*a,**kw):
    return subprocess.check_output(a,timeout=12,**kw)
assert {x['ifname'] for x in json.loads(run('ip','-j','link','show'))}=={'lo'}
assert not json.loads(run('nft','-j','list','ruleset'))['nftables'][1:]
template=Path('integration/openwrt/opennds-netflow.config').read_text()
key='0123456789abcdef'*4
staged=template+"    option faskey '"+key+"'\n"
enabled=staged.replace("option enabled '0'","option enabled '1'").replace("option auto_run '0'","option auto_run '1'")
exe=os.path.abspath(sys.argv[1])
def put(p,value):
    Path(p).write_text(value)
    Path(p).chmod(0o600)
with tempfile.TemporaryDirectory(prefix='nf-nds-runtime-') as tmp:
    cwd=os.getcwd()
    os.chdir(tmp)
    for p in ('state','state/identity','active'):
        Path(p).mkdir(mode=0o700)
    put('state/identity/fas.key',key+'\n')
    put('state/opennds.disabled',staged)
    put('active/opennds',enabled)
    p=subprocess.Popen(['/usr/bin/sleep','60'])
    try:
        for _ in range(100):
            if os.path.samefile(f'/proc/{p.pid}/exe','/usr/bin/sleep'):break
            time.sleep(.01)
        else:raise AssertionError('fixture process identity unavailable')
        def check(c='config-ok',t='table-ok'):
            print(run(exe,str(p.pid),c,t).decode(),end='')
        check(t='table-missing')
        run('nft','add','table','inet','nds_filter')
        check()
        run('nft','add','table','ip','nds_filter')
        check(t='table-ambiguous')
        run('nft','delete','table','ip','nds_filter')
        put('active/opennds',enabled.replace("option flow_offloading_enable '0'","option flow_offloading_enable '1'"))
        check(c='config-invalid')
        put('active/opennds',enabled)
        check()
    finally:
        p.terminate();p.wait(timeout=5)
    result=subprocess.run([exe,str(p.pid),'config-ok','table-ok'],capture_output=True,text=True,timeout=10)
    assert result.returncode==3,result.stderr
    print(result.stdout,end='')
    os.chdir(cwd)
print('PASS: actual nft table presence/ambiguity, pinned synthetic config and process death/change rejected')
