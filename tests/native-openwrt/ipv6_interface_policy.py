"""Changed per-interface IPv6 gate, real disposable network namespace."""
import ctypes,json,os,subprocess,sys,time
assert os.geteuid()==0 and os.stat('/proc/self/ns/net').st_ino!=os.stat('/proc/1/ns/net').st_ino
def ip(*args):return subprocess.check_output(['/usr/sbin/ip',*args],timeout=5)
assert {x['ifname'] for x in json.loads(ip('-j','link','show'))}=={'lo'}
assert not json.loads(ip('-j','-4','route','show','table','main'))
def put(name,val):
    with open('/proc/sys/net/ipv6/conf/'+name+'/forwarding','w') as f:f.write(str(val)+'\n')
put('all',0);put('default',0)
ip('link','set','lo','up')
ip('link','add','nf-test','type','dummy')
ip('link','set','nf-test','up')
probe=ctypes.CDLL(sys.argv[1]).nf_ipv6_kernel_observe
probe.argtypes=[ctypes.c_int64];probe.restype=ctypes.c_int
def check():return probe(time.monotonic_ns()//1000000+1500)
assert check()==1
put('nf-test',1)
assert open('/proc/sys/net/ipv6/conf/all/forwarding').read().strip()=='0'
assert open('/proc/sys/net/ipv6/conf/default/forwarding').read().strip()=='0'
assert not check()
put('nf-test',0)
assert check()==1
ip('link','delete','nf-test')
assert check()==1 and not probe(0)
print('PASS: per-interface IPv6 forwarding rejected even when all/default are zero')
