"""Real routed IPv6 traffic in fresh disposable network namespaces only."""
import json
import os
from pathlib import Path
import select
import subprocess

assert os.geteuid()==0
assert os.stat('/proc/self/ns/net').st_ino!=os.stat('/proc/1/ns/net').st_ino
def run(*args, **kw):
    return subprocess.check_output(args, timeout=8, **kw)
assert {x['ifname'] for x in json.loads(run('ip','-j','link','show'))}=={'lo'}
assert not json.loads(run('ip','-j','-4','route','show','table','main'))
assert not json.loads(run('ip','-j','-6','route','show','table','main'))
assert not json.loads(run('nft','-j','list','ruleset'))['nftables'][1:]
children=[]
zones={}
def peer(zone, number):
    child=subprocess.Popen(['unshare','--net','--','sh','-c','echo ready; exec sleep 120'],
                           stdout=subprocess.PIPE, text=True)
    children.append(child)
    assert select.select([child.stdout],[],[],5)[0] and child.stdout.readline().strip()=='ready'
    assert os.stat(f'/proc/{child.pid}/ns/net').st_ino!=os.stat('/proc/self/ns/net').st_ino
    remote='p'+str(number)
    prefix=f'2001:db8:{number}::'
    run('ip','link','add',zone,'type','veth','peer','name',remote)
    run('ip','link','set',remote,'netns',str(child.pid))
    run('ip','link','set',zone,'up')
    run('ip','-6','addr','add',prefix+'1/64','dev',zone,'nodad')
    def inside(*args):
        return run('nsenter','-t',str(child.pid),'-n','--',*args)
    inside('ip','link','set','lo','up')
    inside('ip','link','set',remote,'up')
    inside('ip','-6','addr','add',prefix+'2/64','dev',remote,'nodad')
    inside('ip','-6','route','add','default','via',prefix+'1','dev',remote)
    zones[zone]=(child.pid,prefix+'2')
def ping(src,dst,allow):
    pid,_=zones[src]
    _,address=zones[dst]
    ret=subprocess.run(['nsenter','-t',str(pid),'-n','--','ping','-6','-c','1','-W','1',address],
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=5).returncode
    assert ret==(0 if allow else 1),(src,dst,allow,ret)
try:
    for n,zone in enumerate(('br-subscriber','br-guest','br-lan','wan'),1):
        peer(zone,n)
    Path('/proc/sys/net/ipv6/conf/all/forwarding').write_text('1\n')
    denied=[('br-subscriber','wan'),('wan','br-subscriber'),
            ('br-subscriber','br-lan'),('br-lan','br-subscriber'),
            ('br-subscriber','br-guest'),('br-guest','br-subscriber'),
            ('br-guest','br-lan'),('br-lan','br-guest')]
    permitted=[('br-guest','wan'),('wan','br-guest'),('br-lan','wan'),('wan','br-lan')]
    for src,dst in denied+permitted:
        ping(src,dst,True)
    root=Path('integration/openwrt/fw4')
    batch='table inet fw4 {\n'+(root/'table-pre/90-netflow.nft').read_text()
    batch+='\nchain forward { type filter hook forward priority 0; policy accept;\n'
    batch+=(root/'chain-pre/forward/90-netflow.nft').read_text()
    batch+='\nct state established,related accept\n}\n}\n'
    run('nft','-f','-',input=batch.encode())
    # Empty and populated heartbeat both deny all subscriber IPv6 forwarding.
    for phase in range(2):
        if phase:
            run('nft','add','element','inet','fw4','nf_alive','{','"br-subscriber"','timeout','60s','}')
        for src,dst in denied:
            ping(src,dst,False)
        for src,dst in permitted:
            ping(src,dst,True)
    print('PASS: subscriber IPv6 deny with either heartbeat; guest/admin IPv6 routed isolation; unrelated synthetic WAN traffic unchanged')
finally:
    for child in children:
        child.terminate()
    for child in children:
        child.wait(timeout=5)
