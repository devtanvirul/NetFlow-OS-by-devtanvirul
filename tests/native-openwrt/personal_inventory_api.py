"""Run actual CGI with disposable private bridge, never on production."""
import json
import os
from pathlib import Path
import subprocess
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from test_admin_api import AdminAPI

def ip(*args):
    return subprocess.run(['/usr/sbin/ip',*args],check=True,capture_output=True,timeout=10).stdout
if os.geteuid()!=0 or os.stat('/proc/self/ns/net').st_ino==os.stat('/proc/1/ns/net').st_ino:
    raise SystemExit('isolated network namespace required')
if {x['ifname'] for x in json.loads(ip('-j','link','show'))}!={'lo'}:
    raise SystemExit('namespace not empty')
AdminAPI.setUpClass()
t=AdminAPI()
try:
    t.setUp()
    path='/devices/personal'
    before=t.path.read_bytes()
    assert t.call(path)==(200,{'state':'unavailable','items':[]})
    for dev,addr in [('br-lan','192.168.1.1/24'),('br-subscriber','10.77.30.1/24')]:
        ip('link','add',dev,'type','bridge')
        ip('address','add',addr,'dev',dev)
        ip('link','set',dev,'up')
    status,v=t.call(path)
    assert status==200 and v['state']=='observed' and not v['items']
    ip('neigh','replace','192.168.1.20','lladdr','02:00:00:00:00:20','nud','reachable','dev','br-lan')
    ip('neigh','replace','10.77.30.20','lladdr','02:00:00:00:00:20','nud','reachable','dev','br-subscriber')
    status,v=t.call(path)
    assert status==200 and v['state']=='observed' and v['items']==[dict(ip='192.168.1.20',mac='02:00:00:00:00:20',connection_type='unknown',router='unknown')]
    assert t.call(path,token=t.viewer)[0]==403
    ip('link','set','br-lan','down')
    assert t.call(path)==(200,{'state':'unavailable','items':[]})
    assert t.path.read_bytes()==before
    print('PASS: authenticated actual private inventory, unavailable/empty/observed, zone exclusion, viewer denial, unchanged database')
finally:
    t.tearDown()
    AdminAPI.tearDownClass()
