"""Targeted disposable network namespace, never a production interface."""
import ctypes
import json
import os
import subprocess
import sys
from pathlib import Path
def ip(*args):
    return subprocess.run(['/usr/sbin/ip',*args],check=True,capture_output=True,timeout=10).stdout
if os.geteuid()!=0 or os.stat('/proc/self/ns/net').st_ino==os.stat('/proc/1/ns/net').st_ino:
    raise SystemExit('requires isolated namespace')
if {d['ifname'] for d in json.loads(ip('-j','link','show'))}!={'lo'} or json.loads(ip('-j','-4','route','show','table','main')):
    raise SystemExit('namespace not empty')
dev='nf-uplink'
ip('link','add',dev,'type','dummy')
ip('link','set',dev,'up')
ip('address','add','198.51.100.2/24','dev',dev)
ip('route','add','default','via','198.51.100.1','dev',dev)
subprocess.run([str(Path(sys.argv[1]).resolve()),dev],check=True,timeout=20)
probe=ctypes.CDLL(str(Path(sys.argv[2]).resolve())).nf_observe_uplink_ipv4
probe.argtypes=[ctypes.c_char_p,ctypes.c_int]
probe.restype=ctypes.c_int
assert probe(dev.encode(),0)==2
ip('link','set',dev,'down')
assert probe(dev.encode(),0)==0
ip('link','set',dev,'up')
# Linux may remove the default route on administrative link-down.
# Restore the known isolated fixture explicitly before positive readback.
ip('route','replace','default','via','198.51.100.1','dev',dev)
assert probe(dev.encode(),0)==2
print('PASS: independent down-only transition with clear baseline and restored clear observation',flush=True)

# Noncanonical policy rules are unsupported even with an unchanged main table.
ip('-4','rule','add','priority','100','fwmark','1','lookup','100')
assert probe(dev.encode(),0)==0
ip('-4','rule','del','priority','100')
assert probe(dev.encode(),0)==2
ip('-4','rule','add','priority','101','from','198.51.100.0/24','lookup','main')
assert probe(dev.encode(),0)==0
ip('-4','rule','del','priority','101')
assert probe(dev.encode(),0)==2
ip('-4','rule','del','priority','32767')
assert probe(dev.encode(),0)==0
ip('-4','rule','add','priority','32767','lookup','default')
assert probe(dev.encode(),0)==2
print('PASS: unsupported policy selectors and missing default rule rejected, restored baseline clear',flush=True)
