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
    child=subprocess.Popen(['unshare','--net','--','sh','-c','echo ready; exec sleep 180'],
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
    # Synthetic static neighbors remove asynchronous NDP from this routed
    # boundary test. NDP itself remains a separate unqualified product gate.
    router_mac=json.loads(run('ip','-j','link','show','dev',zone))[0]['address']
    peer_mac=json.loads(inside('ip','-j','link','show','dev',remote))[0]['address']
    run('ip','-6','neigh','replace',prefix+'2','lladdr',peer_mac,'nud','permanent','dev',zone)
    inside('ip','-6','neigh','replace',prefix+'1','lladdr',router_mac,'nud','permanent','dev',remote)
    zones[zone]=(child.pid,prefix+'2')
def ping(src,dst,allow):
    pid,_=zones[src]
    _,address=zones[dst]
    result=subprocess.run(['nsenter','-t',str(pid),'-n','--','ping','-6','-c','1','-W','3',address],
                       stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=5)
    if result.returncode!=(0 if allow else 1):
        print('Synthetic ping result:',src,dst,allow,result.returncode,result.stdout,flush=True)
        for command in (('ip','-6','route','show'),('ip','-6','neigh','show'),('ip','-6','addr','show')):
            print(run(*command).decode(),flush=True)
            print(run('nsenter','-t',str(pid),'-n','--',*command).decode(),flush=True)
        raise AssertionError((src,dst,allow,result.returncode))
try:
    for n,zone in enumerate(('br-subscriber','br-guest','br-lan','wan'),1):
        peer(zone,n)
    # Explicit forwarding on every synthetic router link, never on host.
    for name in ('all','default',*zones):
        setting=Path('/proc/sys/net/ipv6/conf')/name/'forwarding'
        setting.write_text('1\n')
        assert setting.read_text().strip()=='1'
    for zone,(pid,address) in zones.items():
        # Positive direct path control in addition to every routed baseline.
        gateway=address[:-1]+'1'
        run('nsenter','-t',str(pid),'-n','--','ping','-6','-c','1','-W','3',gateway)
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
