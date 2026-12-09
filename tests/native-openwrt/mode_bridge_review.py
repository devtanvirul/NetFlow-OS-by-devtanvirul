"""Actual kernel mode-specific bridge membership, disposable namespace only."""
import ctypes,json,os,subprocess,sys,time
assert os.geteuid()==0 and os.stat('/proc/self/ns/net').st_ino!=os.stat('/proc/1/ns/net').st_ino
def ip(*args):return subprocess.check_output(['/usr/sbin/ip',*args],timeout=5)
assert {x['ifname'] for x in json.loads(ip('-j','link','show'))}=={'lo'}
assert not json.loads(ip('-j','-4','route','show','table','main'))
def link(n,k):ip('link','add',n,'type',k);ip('link','set',n,'up')
for n in ('br-lan','br-subscriber'):link(n,'bridge')
for n in ('wan','lan1','lan2','lan3','lan4','sta-test','pppoe-wan','ap-test'):link(n,'dummy')
for n,b in (('lan1','br-subscriber'),('lan2','br-subscriber'),('lan3','br-lan'),('lan4','br-lan'),('ap-test','br-lan')):ip('link','set',n,'master',b)
class Member(ctypes.Structure):
    _fields_=[('name',ctypes.c_char_p),('zone',ctypes.c_int)]
lib=ctypes.CDLL(sys.argv[1])
fn=lib.nf_observe_mode_bridge_membership
fn.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.POINTER(Member),ctypes.c_uint,ctypes.c_int64]
fn.restype=ctypes.c_int
def check(mode,dev,guest=0,members=((b'ap-test',1),)):
    a=(Member*len(members))(*(Member(n,z) for n,z in members))
    return fn(mode,dev,guest,a,len(a),time.monotonic_ns()//1000000+1500)
assert check(0,b'wan') and check(1,b'pppoe-wan') and check(2,b'sta-test')
assert not check(2,b'wan') and not check(2,b'ap-test') and not check(2,b'br-lan')
ip('link','set','sta-test','master','br-subscriber')
assert not check(2,b'sta-test',members=((b'ap-test',1),(b'sta-test',2)))
ip('link','set','sta-test','nomaster')
assert check(2,b'sta-test')
ip('link','set','pppoe-wan','master','br-lan')
assert not check(1,b'pppoe-wan',members=((b'ap-test',1),(b'pppoe-wan',1)))
ip('link','set','pppoe-wan','nomaster')
assert check(1,b'pppoe-wan')
ip('link','set','wan','master','br-lan')
assert not check(0,b'wan') and not check(1,b'pppoe-wan') and not check(2,b'sta-test')
ip('link','set','wan','nomaster')
ip('link','delete','sta-test')
assert not check(2,b'sta-test')
print('PASS: all three mode bridge contracts, uplink/AP alias and upstream bridge attachment rejection')
