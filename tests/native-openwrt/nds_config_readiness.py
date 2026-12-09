"""Private synthetic configuration fixture. Never reads actual router paths."""
import ctypes
import os
from pathlib import Path
import sys
import tempfile
import time
assert os.geteuid()==0
lib=ctypes.CDLL(sys.argv[1])
probe=lib.nf_nds_config_observe
probe.argtypes=[ctypes.c_int64]
probe.restype=ctypes.c_int
template=Path("integration/openwrt/opennds-netflow.config").read_text()
key="0123456789abcdef"*4
staged=template+"    option faskey '"+key+"'\n"
enabled=staged.replace("option enabled '0'","option enabled '1'").replace("option auto_run '0'","option auto_run '1'")
def check():
    return probe(time.monotonic_ns()//1000000+1000)
def put(p,value):
    p.write_text(value)
    p.chmod(0o600)
with tempfile.TemporaryDirectory(prefix="nf-nds-config-") as tmp:
    os.chdir(tmp)
    for p in ("state","state/identity","active"):
        Path(p).mkdir(mode=0o700)
    k=Path("state/identity/fas.key")
    s=Path("state/opennds.disabled")
    a=Path("active/opennds")
    put(k,key+"\n")
    put(s,staged)
    put(a,enabled)
    assert check()==1 and not probe(0)
    put(a,enabled.replace("br-subscriber","br-lan"))
    assert not check()
    put(a,enabled.replace(key,"a"*64))
    assert not check()
    put(a,enabled+"    option enabled '0'\n")
    assert not check()
    put(a,enabled)
    a.chmod(0o644)
    assert not check()
    a.chmod(0o600)
    put(s,staged.replace("option flow_offloading_enable '0'","option flow_offloading_enable '1'"))
    assert not check()
    put(s,staged)
    put(k,"a"*64+"\n")
    assert not check()
    put(k,key+"\n")
    a.unlink()
    a.symlink_to(s.resolve())
    assert not check()
    a.unlink()
    put(a,enabled)
    assert check()==1
    os.chdir("/")
print("PASS: exact private openNDS configuration, key consistency, unsafe mode/symlink and mutation rejection")
