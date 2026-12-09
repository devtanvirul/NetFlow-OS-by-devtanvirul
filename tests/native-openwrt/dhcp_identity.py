"""Actual dnsmasq executable identity in disposable network namespace."""
import ctypes
import json
import os
import shutil
import subprocess
import sys
import time
if os.geteuid()!=0 or os.stat('/proc/self/ns/net').st_ino==os.stat('/proc/1/ns/net').st_ino:
    raise SystemExit('requires isolated namespace')
def ip(*args):
    return subprocess.check_output(['/usr/sbin/ip',*args],timeout=5)
assert {x['ifname'] for x in json.loads(ip('-j','link','show'))}=={'lo'}
assert not json.loads(ip('-j','-4','route','show','table','main'))
ip('link','set','lo','up')
assert shutil.which('dnsmasq')=='/usr/sbin/dnsmasq'
lib=ctypes.CDLL(sys.argv[1])
observe=lib.nf_dnsmasq_identity
for name in ('nf_dnsmasq_generation','nf_opennds_generation'):
    fn=getattr(lib,name)
    fn.argtypes=[ctypes.c_int,ctypes.c_int64,ctypes.POINTER(ctypes.c_uint64)]
    fn.restype=ctypes.c_int
observe.argtypes=[ctypes.c_int,ctypes.c_int64]
observe.restype=ctypes.c_int
def probe(pid):
    return observe(pid,time.monotonic_ns()//1000000+1500)
def stop(p):
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=3)
args=['/usr/sbin/dnsmasq','--no-daemon','--conf-file=/dev/null','--port=15353','--no-resolv','--no-hosts','--listen-address=127.0.0.1','--bind-interfaces','--user=root','--pid-file=']
assert not probe(0) and not probe(1) and not probe(os.getpid())
p=subprocess.Popen(args,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
other=None
try:
    for _ in range(50):
        if p.poll() is not None:
            raise RuntimeError('dnsmasq fixture exited')
        if probe(p.pid):
            break
        time.sleep(.05)
    else:
        raise RuntimeError('actual executable identity not accepted')
    token=ctypes.c_uint64()
    def generation(pid,fn=lib.nf_dnsmasq_generation):
        token.value=0
        return fn(pid,time.monotonic_ns()//1000000+1500,ctypes.byref(token))
    assert generation(p.pid)==1
    expected=token.value
    ticks=int(open(f'/proc/{p.pid}/stat').read().rsplit(')',1)[1].split()[19])
    assert expected==(ticks<<22)|p.pid
    assert generation(p.pid)==1 and token.value==expected
    assert not generation(p.pid,lib.nf_opennds_generation) and not token.value
    assert not observe(p.pid,0)
    other=subprocess.Popen(['unshare','--net','--','sh','-c','ip link set lo up; exec "$@"','sh',*args],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    for _ in range(50):
        if other.poll() is not None:
            raise RuntimeError('other namespace daemon exited')
        try:
            if os.path.samefile('/proc/%d/exe'%other.pid,'/usr/sbin/dnsmasq'):
                break
        except FileNotFoundError:
            pass
        time.sleep(.05)
    else:
        raise RuntimeError('other namespace daemon not launched')
    assert not probe(other.pid)
    assert probe(p.pid)
finally:
    if other is not None:
        stop(other)
    stop(p)
assert not probe(p.pid)
assert not generation(p.pid) and not token.value
print('PASS: actual daemon generation matches kernel start ticks; wrong executable and exited PID rejected')
print('PASS: real dnsmasq executable identity, unrelated PID, exited PID, expired deadline and other-namespace rejection')
