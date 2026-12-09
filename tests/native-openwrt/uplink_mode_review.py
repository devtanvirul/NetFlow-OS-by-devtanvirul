"""Actual kernel evidence with synthetic interfaces; no radio/PPP server."""
import ctypes,json,os,subprocess,sys,time
assert os.geteuid()==0 and os.stat('/proc/self/ns/net').st_ino!=os.stat('/proc/1/ns/net').st_ino
def ip(*args):return subprocess.check_output(['/usr/sbin/ip',*args],timeout=5)
assert {x['ifname'] for x in json.loads(ip('-j','link','show'))}=={'lo'}
assert not json.loads(ip('-j','-4','route','show','table','main'))
def link(name,kind,addr):
    ip('link','add',name,'type',kind);ip('link','set',name,'up')
    ip('addr','add',addr,'dev',name)
link('br-lan','bridge','192.168.1.1/24')
link('br-subscriber','bridge','10.77.30.1/24')
link('sta-test','dummy','198.51.100.20/24')
ip('route','add','default','via','198.51.100.1','dev','sta-test')
fn=ctypes.CDLL(sys.argv[1]).nf_observe_mode_uplink_match
fn.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint,ctypes.c_char_p,ctypes.c_int64]
fn.restype=ctypes.c_int
def check(mode=2,dev=b'sta-test',local=b'198.51.100.20',prefix=24,peer=b'198.51.100.1',guest=0):
    return fn(mode,dev,guest,local,prefix,peer,time.monotonic_ns()//1000000+1500)
assert check()==1
assert not check(local=b'198.51.100.21') and not check(peer=b'198.51.100.2')
assert not check(guest=1) and not check(mode=0)
ip('rule','add','priority','100','fwmark','1','lookup','100')
assert not check()
ip('rule','del','priority','100')
assert check()==1
ip('link','del','sta-test')
link('pppoe-wan','dummy','198.51.100.20/32')
ip('route','add','198.51.100.1/32','dev','pppoe-wan')
ip('route','add','default','via','198.51.100.1','dev','pppoe-wan')
assert not check(mode=1,dev=b'pppoe-wan',prefix=32)
print('PASS: real kernel WISP-shaped DHCP matching and policy rejection; non-point-to-point PPP substitute rejected')
