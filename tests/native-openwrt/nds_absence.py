"""Actual /proc executable inventory, disposable PID + net namespace only."""
import ctypes
import os
import subprocess
import sys
import time
assert os.geteuid()==0 and os.getpid()==1
assert os.stat('/proc/self/ns/pid').st_ino==os.stat('/proc/1/ns/pid').st_ino
probe=ctypes.CDLL(sys.argv[1]).nf_opennds_absence_observe
probe.argtypes=[ctypes.c_int64]
probe.restype=ctypes.c_int
def absent():
    return probe(time.monotonic_ns()//1000000+1500)
assert absent()==1 and not probe(0)
p=subprocess.Popen(['not-opennds','60'],executable='/usr/bin/sleep')
try:
    assert os.path.samefile(f'/proc/{p.pid}/exe','/usr/bin/sleep')
    assert not absent()
finally:
    p.terminate()
    p.wait(timeout=3)
assert absent()==1
print('PASS: actual executable inventory rejects surviving unregistered daemon regardless of argv0; reaped absence and deadline checks')
