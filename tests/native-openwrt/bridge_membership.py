"""Read actual bridge membership in a new disposable namespace."""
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
class Member(ctypes.Structure):
    _fields_=[('name',ctypes.c_char_p),('zone',ctypes.c_int)]
observe=ctypes.CDLL(sys.argv[1]).nf_observe_bridge_membership
observe.argtypes=[ctypes.c_int,ctypes.POINTER(Member),ctypes.c_uint,ctypes.c_int64]
observe.restype=ctypes.c_int
def probe(guest=0,members=()):
    a=(Member*len(members))(*(Member(n.encode(),z) for n,z in members))
    return observe(guest,a,len(members),time.monotonic_ns()//1000000+1500)
def link(n,k):
    ip('link','add',n,'type',k)
    ip('link','set',n,'up')
def attach(n,b):
    ip('link','set',n,'master',b)
assert not probe()
for n in ('br-lan','br-subscriber'):
    link(n,'bridge')
for n in ('wan','lan1','lan2','lan3','lan4'):
    link(n,'dummy')
for n in ('lan1','lan2'):
    attach(n,'br-subscriber')
for n in ('lan3','lan4'):
    attach(n,'br-lan')
assert probe()==1
assert not probe(1)
assert not observe(0,None,1,time.monotonic_ns()//1000000+1500)
assert not observe(0,None,0,0)
ip('link','set','lan1','nomaster')
attach('lan1','br-lan')
assert not probe()
ip('link','set','lan1','nomaster')
attach('lan1','br-subscriber')
assert probe()==1
attach('wan','br-lan')
assert not probe()
ip('link','set','wan','nomaster')
link('ap-test','dummy')
attach('ap-test','br-lan')
assert not probe()
assert probe(0,[('ap-test',1)])==1
assert not probe(0,[('ap-test',2)])
assert not probe(0,[('ap-test',1),('ap-test',1)])
assert not probe(0,[('lan3',1),('ap-test',1)])
link('br-guest','bridge')
assert not probe(0,[('ap-test',1)])
assert probe(1,[('ap-test',1)])==1
link('guest-ap','dummy')
attach('guest-ap','br-guest')
assert not probe(1,[('ap-test',1)])
assert probe(1,[('ap-test',1),('guest-ap',3)])==1
ip('link','del','br-guest')
assert not probe(1,[('ap-test',1),('guest-ap',3)])
assert probe(0,[('ap-test',1)])==1
ip('link','del','br-subscriber')
link('br-subscriber','dummy')
assert not probe(0,[('ap-test',1)])
print('PASS: actual bridge type, LAN port assignments, WAN isolation, guest and explicit extra member inventory')
