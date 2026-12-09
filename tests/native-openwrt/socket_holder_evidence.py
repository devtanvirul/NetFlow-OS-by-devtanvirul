"""Socket holder evidence with actual duplicated/inherited FDs. No router paths."""
import ctypes,json,os,socket,subprocess,sys,time,select
from contextlib import ExitStack
assert os.geteuid()==0 and os.getpid()==1
def ip(*args):return subprocess.check_output(['/usr/sbin/ip',*args],timeout=5)
assert {x['ifname'] for x in json.loads(ip('-j','link','show'))}=={'lo'}
assert not json.loads(ip('-j','-4','route','show','table','main'))
ip('link','set','lo','up')
for addr in ('192.168.1.1','10.77.30.1'):
    ip('addr','add',addr+'/24','dev','lo')
lib=ctypes.CDLL(sys.argv[1])
dhcp=lib.nf_dhcp_dns_exclusive_observe
dhcp.argtypes=[ctypes.c_int,ctypes.c_int,ctypes.c_int64];dhcp.restype=ctypes.c_int
web=lib.nf_web_listener_exclusive
web.argtypes=[ctypes.c_int,ctypes.c_int,ctypes.c_int64];web.restype=ctypes.c_int
owned=lib.nf_dhcp_dns_owned_observe
owned.argtypes=dhcp.argtypes;owned.restype=ctypes.c_int
web_owned=lib.nf_web_listener_owned
web_owned.argtypes=web.argtypes;web_owned.restype=ctypes.c_int
def end():return time.monotonic_ns()//1000000+1500
def bind(addr,port,kind):
    s=socket.socket(socket.AF_INET,kind)
    s.bind((addr,port))
    if kind==socket.SOCK_STREAM:s.listen()
    return s
def stop(p):
    if p.poll() is None:p.terminate();p.wait(timeout=3)
    p.stdout.close()
def holder(stack,sockets,thread=False):
    code='import time,threading;'+('threading.Thread(target=time.sleep,args=(60,),daemon=True).start();' if thread else '')+'print("ready",flush=True);time.sleep(60)'
    p=subprocess.Popen([sys.executable,'-c',code],pass_fds=tuple(x.fileno() for x in sockets),stdout=subprocess.PIPE)
    stack.callback(stop,p)
    assert select.select([p.stdout],[],[],5)[0] and p.stdout.readline()==b'ready\n'
    return p
with ExitStack() as stack:
    dns=[stack.enter_context(bind(a,53,k)) for a in ('192.168.1.1','10.77.30.1') for k in (socket.SOCK_STREAM,socket.SOCK_DGRAM)]
    dns.append(stack.enter_context(bind('0.0.0.0',67,socket.SOCK_DGRAM)))
    server=holder(stack,dns,True)
    extra=holder(stack,dns[:1])
    assert owned(server.pid,0,end())==1
    assert not dhcp(server.pid,0,end()) # designated owner plus inherited FDs
    for sock in dns:sock.close()
    assert not dhcp(server.pid,0,end()) # unrelated surviving holder
    stop(extra)
    assert dhcp(server.pid,0,end())==1 and not dhcp(server.pid,0,0)
    stop(server)
    assert not dhcp(server.pid,0,end())
with ExitStack() as stack:
    a=stack.enter_context(bind('192.168.1.1',443,socket.SOCK_STREAM))
    b=stack.enter_context(bind('10.77.30.1',8080,socket.SOCK_STREAM))
    admin=holder(stack,[a],True);portal=holder(stack,[b])
    extra=holder(stack,[a])
    assert web_owned(admin.pid,portal.pid,end())==1
    assert not web(admin.pid,portal.pid,end())
    a.close();b.close()
    assert not web(admin.pid,portal.pid,end())
    stop(extra)
    assert web(admin.pid,portal.pid,end())==1
    assert not web(portal.pid,admin.pid,end()) and not web(admin.pid,portal.pid,0)
    stop(portal)
    assert not web(admin.pid,portal.pid,end())
print('PASS: actual DHCP and web socket shared-holder rejection, visible thread tables, stable designated ownership and exit/deadline rejection')
