"""Disposable IPv4 socket inventory test; no native router service is run."""
import ctypes
import json
import os
import socket
import subprocess
import sys
import time
from contextlib import ExitStack
if os.geteuid()!=0 or os.stat('/proc/self/ns/net').st_ino==os.stat('/proc/1/ns/net').st_ino:
    raise SystemExit('requires isolated namespace')
def ip(*args):
    return subprocess.check_output(['/usr/sbin/ip',*args],timeout=5)
assert {x['ifname'] for x in json.loads(ip('-j','link','show'))}=={'lo'}
assert not json.loads(ip('-j','-4','route','show','table','main'))
ip('link','set','lo','up')
for addr in ('192.168.1.1','10.77.30.1','10.77.31.1','198.51.100.1'):
    ip('addr','add',addr+'/24','dev','lo')
observe=ctypes.CDLL(sys.argv[1]).nf_dhcp_dns_bindings_observe
observe.argtypes=[ctypes.c_int,ctypes.c_int64]
observe.restype=ctypes.c_int
def probe(guest=0):
    return observe(guest,time.monotonic_ns()//1000000+1500)
def bind(addr,port,kind,family=socket.AF_INET):
    s=socket.socket(family,kind)
    try:
        if family==socket.AF_INET6:
            s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
        s.bind((addr,port))
        if kind==socket.SOCK_STREAM:
            s.listen(2)
        return s
    except BaseException:
        s.close()
        raise
def dns(stack,addr):
    for kind in (socket.SOCK_STREAM,socket.SOCK_DGRAM):
        stack.enter_context(bind(addr,53,kind))
assert not probe()
assert not observe(0,0) and not probe(2)
with ExitStack() as stack:
    dns(stack,'192.168.1.1')
    assert not probe()
    dns(stack,'10.77.30.1')
    assert not probe()
    stack.enter_context(bind('0.0.0.0',67,socket.SOCK_DGRAM))
    assert probe()==1 and not probe(1)
    with bind('198.51.100.1',53,socket.SOCK_DGRAM):
        assert not probe()
    with bind('::',53,socket.SOCK_DGRAM,socket.AF_INET6):
        assert not probe()
    with bind('::',547,socket.SOCK_DGRAM,socket.AF_INET6):
        assert not probe()
    with ExitStack() as loop:
        dns(loop,'127.0.0.1')
        assert probe()==1
    with ExitStack() as guest:
        dns(guest,'10.77.31.1')
        assert not probe() and probe(1)==1
    assert probe()==1
assert not probe()
with bind('0.0.0.0',53,socket.SOCK_DGRAM):
    assert not probe()
print('PASS: real DHCP/DNS socket inventory; missing, wrong-zone, wildcard DNS, guest and IPv6 exposure rejection')
