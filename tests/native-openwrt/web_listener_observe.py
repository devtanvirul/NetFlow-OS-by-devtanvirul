#!/usr/bin/env python3
"""Read real kernel TCP listener state in an empty disposable namespace."""
import ctypes
import json
import os
import socket
import subprocess
import sys
import time

if os.geteuid() != 0 or os.stat('/proc/self/ns/net').st_ino == os.stat('/proc/1/ns/net').st_ino:
    raise SystemExit('requires isolated namespace')
def ip(*args):
    return subprocess.check_output(['/usr/sbin/ip', *args], timeout=5)
assert {x['ifname'] for x in json.loads(ip('-j','link','show'))} == {'lo'}
assert not json.loads(ip('-j','-4','route','show','table','main'))
ip('link','set','lo','up')
ip('addr','add','192.168.1.1/24','dev','lo')
ip('addr','add','10.77.30.1/24','dev','lo')
observe = ctypes.CDLL(sys.argv[1]).nf_web_listener_observe
observe.argtypes = [ctypes.c_int, ctypes.c_int64]
observe.restype = ctypes.c_int
def probe(ready):
    return observe(ready, time.monotonic_ns()//1000000+1500)
def listener(addr, port, family=socket.AF_INET):
    s = socket.socket(family, socket.SOCK_STREAM)
    if family == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind((addr,port))
    s.listen(2)
    return s
assert probe(0) == 1 and probe(1) == 0
assert observe(0,0) == 0 and probe(2) == 0
with listener('192.168.1.1',443):
    assert probe(1) == 0 and probe(0) == 0
    with listener('10.77.30.1',8080):
        assert probe(1) == 1 and probe(0) == 0
        with listener('::',443,socket.AF_INET6):
            assert probe(1) == 0 and probe(0) == 0
        with listener('10.77.30.1',443):
            assert probe(1) == 0
        assert probe(1) == 1
assert probe(0) == 1
with listener('0.0.0.0',443):
    assert probe(0) == 0 and probe(1) == 0
with listener('127.0.0.1',8080):
    assert probe(0) == 0 and probe(1) == 0
with listener('127.0.0.1',18080):
    assert probe(0) == 1
assert probe(0) == 1
print('PASS: real kernel listener stop/start, partial, wildcard, wrong-address and IPv6 exposure rejection')
