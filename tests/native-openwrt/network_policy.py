"""Read-only IPv6 observer tested in isolated empty network namespace."""
import ctypes,json,os,subprocess,sys,time
assert os.geteuid()==0 and os.stat('/proc/self/ns/net').st_ino!=os.stat('/proc/1/ns/net').st_ino
def ip(*args):return subprocess.check_output(['/usr/sbin/ip',*args],timeout=5)
assert {x['ifname'] for x in json.loads(ip('-j','link','show'))}=={'lo'}
assert not json.loads(ip('-j','-4','route','show','table','main'))
def set_forward(value):
    with open('/proc/sys/net/ipv6/conf/all/forwarding','w') as f:f.write(str(value)+'\n')
    with open('/proc/sys/net/ipv6/conf/default/forwarding','w') as f:f.write(str(value)+'\n')
set_forward(0)
ip('link','set','lo','up')
probe=ctypes.CDLL(sys.argv[1]).nf_ipv6_kernel_observe
probe.argtypes=[ctypes.c_int64];probe.restype=ctypes.c_int
def check():return probe(time.monotonic_ns()//1000000+1500)
assert check()==1 and not probe(0)
ip('-6','addr','add','fd00::1/64','dev','lo','nodad')
assert not check()
ip('-6','addr','del','fd00::1/64','dev','lo')
assert check()==1
set_forward(1)
assert not check()
set_forward(0)
assert check()==1
print('PASS: isolated actual IPv6 kernel address and forwarding-state rejection')
