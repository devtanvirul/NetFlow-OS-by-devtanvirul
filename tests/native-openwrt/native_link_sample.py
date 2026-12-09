"""Synthetic status parser and actual kernel fake-radio/PPP negative controls."""
import ctypes
import copy
import json
import os
import subprocess
import sys
import time
lib=ctypes.CDLL(sys.argv[1])
class Map(ctypes.Structure):
    _fields_=[('ap',(ctypes.c_char*16)*6),('station',ctypes.c_char*16)]
parse=lib.nf_wireless_map_parse
parse.argtypes=[ctypes.c_char_p,ctypes.c_size_t,ctypes.c_int,ctypes.c_int,ctypes.POINTER(Map)]
parse.restype=ctypes.c_int
links=lib.nf_wireless_links_sample
links.argtypes=[ctypes.POINTER(Map),ctypes.c_int,ctypes.c_int,ctypes.c_int64]
links.restype=ctypes.c_int
ppp=lib.nf_pppoe_session_parse
ppp.argtypes=[ctypes.c_char_p,ctypes.c_size_t,ctypes.c_void_p]
ppp.restype=ctypes.c_int
def fixture(mode,guest):
    out={}
    for i in range(2):
        rows=[dict(section=f'nf_{kind}{i}',ifname=f'ap{j}{i}',config=dict(mode='ap',network=[zone]),vlans=[],stations=[])
              for j,(kind,zone) in enumerate([('personal','lan'),('portal','subscriber'),('guest','guest')][:2+guest])]
        if mode==2 and i==1:
            rows.append(dict(section='nf_sta',ifname='station0',config=dict(mode='sta',network=['wwan'])))
        out[f'radio{i}']=dict(up=True,pending=False,disabled=False,retry_setup_failed=False,interfaces=rows)
    return out
def check(x,mode,guest):
    raw=json.dumps(x).encode()
    m=Map()
    return parse(raw,len(raw),mode,guest,ctypes.byref(m)),m
for mode in range(3):
    for guest in range(2):
        x=fixture(mode,guest)
        ok,m=check(x,mode,guest)
        assert ok and bytes(m.ap[0]).startswith(b'ap00') and (m.station==b'station0')==(mode==2)
        for mutate in (
            lambda a:a['radio0'].update(pending=True),
            lambda a:a['radio0']['interfaces'][0]['config'].update(network=['subscriber']),
            lambda a:a['radio0']['interfaces'][0].update(ifname='wan'),
            lambda a:a['radio0']['interfaces'][0].update(ifname='ap10'),
            lambda a:a['radio0']['interfaces'][0].update(vlans=[{}]),
            lambda a:a['radio0']['interfaces'].pop(),
        ):
            bad=copy.deepcopy(x);mutate(bad)
            assert not check(bad,mode,guest)[0]
out=(ctypes.c_ubyte*10)()
good=b'Id Address Device\n00001234 02:00:00:00:00:01      wan\n'
assert ppp(good,len(good),out)
for raw in (good.replace(b'1234',b'0000'),good.replace(b'02:',b'03:'),good.replace(b'wan',b'lan'),good+good.split(b'\n',1)[1],good[:-1]):
    assert not ppp(raw,len(raw),out)
print('PASS: six wireless mappings, wrong zone/duplicate/missing/pending/VLAN rejection, PPPoE single WAN session parser')
assert os.geteuid()==0 and os.stat('/proc/self/ns/net').st_ino!=os.stat('/proc/1/ns/net').st_ino
def run(*a):
    return subprocess.check_output(a,timeout=5)
assert {x['ifname'] for x in json.loads(run('ip','-j','link','show'))}=={'lo'}
_,m=check(fixture(2,0),2,0)
for name in ('ap00','ap01','ap10','ap11','station0','pppoe-wan'):
    run('ip','link','add',name,'type','dummy')
    run('ip','link','set',name,'up')
end=lambda:time.monotonic_ns()//1000000+1500
assert not links(ctypes.byref(m),2,0,end())
lib.nf_pppoe_link_sample.argtypes=[ctypes.c_int64]
lib.nf_pppoe_link_sample.restype=ctypes.c_int
assert not lib.nf_pppoe_link_sample(end())
print('PASS: actual named dummy interfaces cannot masquerade as radio or PPP kernel links')
