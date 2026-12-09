#!/usr/bin/env python3
"""Real read-only address/route observation on disposable kernel interfaces."""
import ctypes
import json
import os
import subprocess
import sys
import time
if os.geteuid()!=0 or os.stat('/proc/self/ns/net').st_ino==os.stat('/proc/1/ns/net').st_ino:
    raise SystemExit('requires isolated namespace')
def ip(*args):
    return subprocess.check_output(['/usr/sbin/ip',*args],timeout=5)
assert {x['ifname'] for x in json.loads(ip('-j','link','show'))}=={'lo'}
assert not json.loads(ip('-j','-4','route','show','table','main'))
observe=ctypes.CDLL(sys.argv[1]).nf_observe_wired_dhcp_topology
observe.argtypes=[ctypes.c_int,ctypes.c_int64]
observe.restype=ctypes.c_int
def probe(guest=0):
    return observe(guest,time.monotonic_ns()//1000000+1500)
def link(name,kind,address):
    ip('link','add',name,'type',kind)
    ip('link','set',name,'up')
    ip('addr','add',address,'dev',name)
assert probe()==0
link('wan','dummy','198.51.100.2/24')
ip('route','add','default','via','198.51.100.1','dev','wan')
link('br-lan','bridge','192.168.1.1/24')
assert probe()==0
link('br-subscriber','bridge','10.77.30.1/24')
assert probe()==1 and probe(1)==0
assert observe(0,0)==0 and probe(2)==0
ip('addr','add','192.168.1.2/24','dev','br-lan')
assert probe()==0
ip('addr','del','192.168.1.2/24','dev','br-lan')
assert probe()==1
ip('addr','del','10.77.30.1/24','dev','br-subscriber')
ip('addr','add','10.77.30.1/25','dev','br-subscriber')
assert probe()==0
ip('addr','del','10.77.30.1/25','dev','br-subscriber')
ip('addr','add','10.77.30.1/24','dev','br-subscriber')
assert probe()==1
link('br-guest','bridge','10.77.31.1/24')
assert probe()==0 and probe(1)==1
ip('link','del','br-guest')
assert probe()==1
ip('rule','add','priority','100','fwmark','1','lookup','100')
assert probe()==0
ip('rule','del','priority','100')
assert probe()==1
ip('addr','flush','dev','wan')
ip('addr','add','192.168.1.2/24','dev','wan')
ip('route','replace','default','via','192.168.1.254','dev','wan')
assert probe()==0
print('PASS: real wired topology addresses, required local links, guest mode, invalid prefix/extra address, policy and overlap rejection')
