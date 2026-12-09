"""Synthetic intent and reported-status comparison, no router or live files."""
import ctypes
import json
import sys
import copy
lib=ctypes.CDLL(sys.argv[1])
class Intent(ctypes.Structure):
    _fields_=[('ssid',(ctypes.c_char*33)*4),('station_radio',ctypes.c_int),('channel',ctypes.c_int*2)]
class Map(ctypes.Structure):
    _fields_=[('ap',(ctypes.c_char*16)*6),('station',ctypes.c_char*16)]
parse=lib.nf_wireless_intent_parse
parse.argtypes=[ctypes.c_char_p,ctypes.c_size_t,ctypes.c_int,ctypes.c_int,ctypes.POINTER(Intent)]
parse.restype=ctypes.c_int
bound=lib.nf_wireless_map_parse_bound
bound.argtypes=[ctypes.c_char_p,ctypes.c_size_t,ctypes.c_int,ctypes.c_int,ctypes.POINTER(Intent),ctypes.POINTER(Map)]
bound.restype=ctypes.c_int
def fixture(mode,guest):
    lines=[];status={}
    for i in range(2):
        channel='auto' if mode==2 and i==1 else ('6' if i==0 else '44')
        lines += [f"config wifi-device 'radio{i}'"," option type 'mac80211'"," option disabled '0'",f" option channel '{channel}'"]
        rows=[]
        for j,(kind,zone,ssid,enc,iso) in enumerate([('personal','lan','Private Fixture','sae-mixed',False),('portal','subscriber','Portal Fixture','none',True),('guest','guest','Guest Fixture','sae-mixed',True)][:2+guest]):
            name=f'nf_{kind}{i}'
            lines += [f"config wifi-iface '{name}'",f" option device 'radio{i}'"," option mode 'ap'",f" option network '{zone}'",f" option ssid '{ssid}'",f" option encryption '{enc}'",f" option isolate '{int(iso)}'"]
            if enc!='none':lines += [" option key 'fixture-key-12345'"]
            rows.append(dict(section=name,ifname=f'ap{j}{i}',config=dict(mode='ap',network=[zone],ssid=ssid,encryption=enc,isolate=iso)))
        if mode==2 and i==1:
            lines += ["config wifi-iface 'nf_sta'"," option device 'radio1'"," option mode 'sta'"," option network 'wwan'"," option ssid 'Upstream Fixture'"," option encryption 'psk2'"," option key 'fixture-station-key'"]
            rows.append(dict(section='nf_sta',ifname='station0',config=dict(mode='sta',network=['wwan'],ssid='Upstream Fixture',encryption='psk2')))
        status[f'radio{i}']=dict(up=True,pending=False,disabled=False,retry_setup_failed=False,config=dict(channel=channel),interfaces=rows)
    return ('\n'.join(lines)+'\n').encode(),status
def decode(raw,mode,guest):
    i=Intent()
    return parse(raw,len(raw),mode,guest,ctypes.byref(i)),i
def check(status,mode,guest,i):
    raw=json.dumps(status).encode();m=Map()
    return bound(raw,len(raw),mode,guest,ctypes.byref(i),ctypes.byref(m))
for mode in range(3):
    for guest in range(2):
        raw,status=fixture(mode,guest)
        ok,i=decode(raw,mode,guest)
        assert ok and check(status,mode,guest,i)
        assert bytes(i.ssid[0]).startswith(b'Private Fixture')
        assert b'fixture-key' not in bytes(i)
        assert i.station_radio==(1 if mode==2 else -1)
        assert list(i.channel)==[6,0 if mode==2 else 44]
        assert not decode(raw.replace(b"option channel '6'",b"option channel '44'",1),mode,guest)[0]
        assert not decode(raw.replace(b"option channel '6'\n",b'',1),mode,guest)[0]
        assert not decode(raw.replace(b"option type 'mac80211'",b"option type 'unknown'",1),mode,guest)[0]
        bad=copy.deepcopy(status);bad['radio0']['config']['channel']=11
        assert not check(bad,mode,guest,i)
        bad=copy.deepcopy(status);bad['radio0']['config']['channel']=6
        assert check(bad,mode,guest,i)
        bad=copy.deepcopy(status);del bad['radio0']['config']
        assert not check(bad,mode,guest,i)
        bad=raw.replace(b"'Private Fixture'",b'"Private\\x27 Fixture"'.replace(b'\\x27',b"'"))
        assert not decode(bad,mode,guest)[0]
        if mode==2:
            assert not decode(raw.replace(b"option channel 'auto'",b"option channel '44'"),mode,guest)[0]
        for old,new in [(b"option isolate '1'",b"option isolate '0'"),(b"option encryption 'none'",b"option encryption 'psk2'"),(b"option key 'fixture-key-12345'",b"option key 'different-fixture-key'"),(b"option ssid 'Private Fixture'",b"option ssid 'Portal Fixture'"),(b"option disabled '0'",b"option disabled '1'")]:
            assert not decode(raw.replace(old,new,1),mode,guest)[0]
        assert not decode(raw+b"config wifi-iface 'unknown'\n",mode,guest)[0]
        for key,value in [('ssid','Wrong SSID'),('encryption','none'),('isolate',True)]:
            bad=copy.deepcopy(status)
            bad['radio0']['interfaces'][0]['config'][key]=value
            assert not check(bad,mode,guest,i)
        if mode==2:
            bad=copy.deepcopy(status)
            bad['radio0']['interfaces'].append(bad['radio1']['interfaces'].pop())
            assert not check(bad,mode,guest,i)
print('PASS: six snapshot-derived wireless intents; reported channel/SSID/encryption/isolation and station radio checks; invalid channel and literal rejection')
