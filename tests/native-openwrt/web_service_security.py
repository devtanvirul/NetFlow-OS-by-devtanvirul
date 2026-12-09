"""Real kernel sockets and identity with synthetic listeners in isolated namespaces."""
import ctypes,json,os,subprocess,sys,time,select
assert os.geteuid()==0 and os.getpid()==1
def ip(*args):
    return subprocess.check_output(['/usr/sbin/ip',*args],timeout=5)
assert {x['ifname'] for x in json.loads(ip('-j','link','show'))}=={'lo'}
assert not json.loads(ip('-j','-4','route','show','table','main'))
ip('link','set','lo','up')
for addr in ('192.168.1.1','10.77.30.1'):
    ip('addr','add',addr+'/24','dev','lo')
lib=ctypes.CDLL(sys.argv[1])
owned=lib.nf_web_listener_owned
owned.argtypes=[ctypes.c_int,ctypes.c_int,ctypes.c_int64]
owned.restype=ctypes.c_int
gen=lib.nf_uhttpd_generation
gen.argtypes=[ctypes.c_int,ctypes.c_int64,ctypes.POINTER(ctypes.c_uint64)]
gen.restype=ctypes.c_int
absence=lib.nf_uhttpd_absence_observe
absence.argtypes=[ctypes.c_int64]
absence.restype=ctypes.c_int
def end():
    return time.monotonic_ns()//1000000+1500
def listener(addr,port):
    p=subprocess.Popen(['/usr/bin/python3.12','-c','import socket,time,sys;s=socket.socket();s.bind((sys.argv[1],int(sys.argv[2])));s.listen();print("ready",flush=True);time.sleep(60)',addr,str(port)],stdout=subprocess.PIPE)
    if not select.select([p.stdout],[],[],5)[0] or p.stdout.readline()!=b'ready\n':
        p.kill();p.wait(timeout=3);raise RuntimeError('fixture listener startup')
    return p
def stop(p):
    if p.poll() is None:
        p.terminate();p.wait(timeout=3)
    if p.stdout:p.stdout.close()
assert absence(end())==1
a=b=other=None
try:
    a=listener('192.168.1.1',443)
    b=listener('10.77.30.1',8080)
    assert owned(a.pid,b.pid,end())==1
    assert not owned(b.pid,a.pid,end()) and not owned(a.pid,a.pid,end())
    assert not owned(a.pid,b.pid,0)
    g=ctypes.c_uint64()
    assert gen(a.pid,end(),ctypes.byref(g))==1 and g.value
    other=subprocess.Popen(['/usr/bin/sleep','60'])
    assert not owned(a.pid,other.pid,end())
    assert not gen(other.pid,end(),ctypes.byref(g)) and not g.value
    assert not absence(end())
    stop(other);other=None
    assert absence(end())==1
    stop(b)
    assert not owned(a.pid,b.pid,end())
finally:
    for p in (other,b,a):
        if p is not None:stop(p)
print('PASS: real separate web listener ownership, swapped/wrong/exited PID rejection, generation and stopped executable fixtures')
