"""Real kernel socket inode/FD correlation in a disposable network namespace."""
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
for addr in ('192.168.1.1','10.77.30.1','10.77.31.1'):
    ip('addr','add',addr+'/24','dev','lo')
lib=ctypes.CDLL(sys.argv[1])
observe=lib.nf_dhcp_dns_owned_observe
observe.argtypes=[ctypes.c_int,ctypes.c_int,ctypes.c_int64]
observe.restype=ctypes.c_int
def probe(pid,guest=0):
    return observe(pid,guest,time.monotonic_ns()//1000000+1500)
def bind(addr,port,kind):
    s=socket.socket(socket.AF_INET,kind)
    try:
        s.bind((addr,port))
        if kind==socket.SOCK_STREAM:
            s.listen(2)
        return s
    except BaseException:
        s.close()
        raise
other=subprocess.Popen(['sleep','60'])
split=None
try:
    assert not probe(os.getpid())
    with ExitStack() as stack:
        for addr in ('192.168.1.1','10.77.30.1'):
            for kind in (socket.SOCK_STREAM,socket.SOCK_DGRAM):
                stack.enter_context(bind(addr,53,kind))
        # Other process holds DHCP while this process holds DNS.
        split=subprocess.Popen([sys.executable,'-c',
          'import socket,time; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("0.0.0.0",67)); print("ready",flush=True); time.sleep(60)'],
          stdout=subprocess.PIPE)
        import select
        assert select.select([split.stdout],[],[],5)[0]
        assert split.stdout.readline()==b'ready\n'
        assert not probe(os.getpid()) and not probe(split.pid)
        split.terminate()
        split.wait(timeout=5)
        split.stdout.close()
        split=None
        with bind('0.0.0.0',67,socket.SOCK_DGRAM):
            assert probe(os.getpid())==1
            assert not probe(other.pid) and not probe(1)
            assert not observe(os.getpid(),0,0)
            assert not probe(os.getpid(),1)
            with ExitStack() as guest:
                for kind in (socket.SOCK_STREAM,socket.SOCK_DGRAM):
                    guest.enter_context(bind('10.77.31.1',53,kind))
                assert probe(os.getpid(),1)==1 and not probe(os.getpid(),0)
            assert probe(os.getpid())==1
        assert not probe(os.getpid())
finally:
    for p in (split,other):
        if p is not None and p.poll() is None:
            p.kill()
            p.wait(timeout=5)
assert not probe(other.pid)
print('PASS: real socket inode ownership, split-owner and unrelated/exited PID rejection, guest and deadline checks')
