"""Real downstream DHCP/DNS protocol lab, never a production probe.
Translate typed synthetic renderer output into a dnsmasq fixture, not native
OpenWrt UCI/procd/odhcpd. All packet traffic stays in empty network namespaces.
"""
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack

IP = "/usr/sbin/ip"
HOOK = """#!/bin/sh
set -eu
case "$1" in
 deconfig) exit 0 ;;
 bound)
  [ "$interface" = nf-client ]
  printf '%s\\n' "$ip" "$subnet" "$router" "$dns" "$serverid" "$lease" > "$NF_MARKER"
  ;;
 *) exit 1 ;;
esac
"""
EXPECTED = {
    "lan": ("192.168.1.1",100,150,"12h"),
    "subscriber": ("10.77.30.1",2,253,"1h"),
    "guest": ("10.77.31.1",100,150,"1h"),
}
def run(*args, **kw):
    return subprocess.check_output(args, timeout=10, **kw)
def ip(*args):
    return run(IP,*args)
def stop(p):
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=3)
def stop_traced(p):
    # The tracer and synthetic daemon are in a new process group.
    try:
        os.killpg(p.pid,signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        p.wait(timeout=3)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid,signal.SIGKILL)
        except ProcessLookupError:
            pass
        p.wait(timeout=3)
    # Ensure no descendant remains if the tracer exited first.
    try:
        os.killpg(p.pid,signal.SIGKILL)
    except ProcessLookupError:
        pass
def plan(renderer,guest):
    values={}
    for line in run(renderer,str(guest)).decode().splitlines():
        m=re.fullmatch(r"set ((?:network|dhcp)\.[a-z0-9_]+\.[a-z0-9_]+)='([^']*)'",line)
        if m:
            assert m[1] not in values
            values[m[1]]=m[2]
    names=("lan","subscriber","guest") if guest else ("lan","subscriber")
    assert {k.split(".")[1] for k in values if k.startswith("dhcp.")}==set(names)
    result={}
    for name in names:
        address,start,limit,lease=EXPECTED[name]
        n="network."+name+"."
        d="dhcp."+name+"."
        assert values[n+"device"]=="br-"+name and values[n+"proto"]=="static"
        assert values[n+"ipaddr"]==address and values[n+"netmask"]=="255.255.255.0"
        assert (values[d+"interface"],int(values[d+"start"]),int(values[d+"limit"]),values[d+"leasetime"],values[d+"ignore"])==(name,start,limit,lease,"0")
        net=ipaddress.IPv4Network(address+"/24",strict=False)
        result[name]=(address,str(net.network_address+start),str(net.network_address+start+limit-1),lease)
    if not guest:
        assert not any(k.startswith("network.guest.") for k in values)
    return result
def client(stack,index,name,active,addr):
    p=subprocess.Popen(["unshare","--net","--","sleep","120"])
    stack.callback(stop,p)
    for _ in range(100):
        assert p.poll() is None
        if os.stat(f"/proc/{p.pid}/ns/net").st_ino!=os.stat("/proc/self/ns/net").st_ino:
            break
        time.sleep(.02)
    else:
        raise RuntimeError("client namespace not isolated")
    ns=["nsenter","--target",str(p.pid),"--net","--"]
    def cip(*args):
        return run(*ns,IP,*args)
    assert {x["ifname"] for x in json.loads(cip("-j","link","show"))}=={"lo"}
    assert not json.loads(cip("-j","-4","route","show","table","main"))
    peer="nf-peer"+str(index)
    port="nf-port"+str(index)
    ip("link","add",port,"type","veth","peer","name",peer)
    stack.callback(ip,"link","delete",port)
    ip("link","set",peer,"netns",str(p.pid))
    cip("link","set",peer,"name","nf-client")
    cip("link","set","lo","up")
    cip("link","set","nf-client","up")
    if active:
        bridge="br-"+name
        ip("link","add",bridge,"type","bridge","stp_state","0","forward_delay","0")
        stack.callback(ip,"link","delete",bridge)
        ip("addr","add",addr+"/24","dev",bridge)
        ip("link","set",bridge,"up")
        ip("link","set",port,"master",bridge)
    elif name=="wan":
        ip("addr","add","198.51.100.1/24","dev",port)
    ip("link","set",port,"up")
    return ns,cip
def failure_evidence(root,name,ns):
    # These files/commands contain only synthetic lab traffic and state.
    for path in (root/"dnsmasq.log",root/(name+".trace"),root/(name+".capture-error"),root/"send.syscalls"):
        if path.exists():
            print("LAB DIAGNOSTIC "+path.name+"\n"+path.read_text(errors="replace")[-16000:],flush=True)
    for argv in ((IP,"-br","link","show"),(IP,"-br","addr","show"),
                 ("bridge","link","show"),("ss","-lnup"),
                 (*ns,IP,"-br","link","show"),(*ns,IP,"-br","addr","show")):
        try:
            print("LAB DIAGNOSTIC "+str(argv)+"\n"+run(*argv).decode(errors="replace")[-12000:],flush=True)
        except (subprocess.SubprocessError,OSError) as exc:
            print("LAB DIAGNOSTIC unavailable: "+str(exc),flush=True)
def case(renderer,guest):
    pools=plan(renderer,guest)
    with tempfile.TemporaryDirectory(prefix="nf-downstream-") as tmp, ExitStack() as stack:
        root=Path(tmp)
        hook=root/"hook"
        hook.write_text(HOOK)
        hook.chmod(0o700)
        clients={}
        for i,name in enumerate(("lan","subscriber","guest","wan")):
            clients[name]=client(stack,i,name,name in pools,pools[name][0] if name in pools else None)
        args=[shutil.which("dnsmasq"),"--no-daemon","--conf-file=/dev/null",
              "--no-resolv","--no-hosts","--bind-interfaces","--except-interface=lo",
              "--user=root","--dhcp-authoritative","--log-dhcp","--address=/nf-readiness.test/192.0.2.42",
              f"--dhcp-leasefile={root/'leases'}",f"--pid-file={root/'pid'}"]
        for name,(addr,low,high,lease) in pools.items():
            args += [f"--interface=br-{name}",f"--dhcp-range=set:{name},{low},{high},255.255.255.0,{lease}",
                     f"--dhcp-option=tag:{name},3,{addr}",f"--dhcp-option=tag:{name},6,{addr}"]
        daemon_log=stack.enter_context((root/"dnsmasq.log").open("wb"))
        daemon=subprocess.Popen([shutil.which("strace"),"-f","-tt","-s","64",
             "-e","trace=sendto,sendmsg,ioctl,setsockopt","-o",str(root/"send.syscalls"),*args],
             stdout=subprocess.DEVNULL,stderr=daemon_log,start_new_session=True)
        stack.callback(stop_traced,daemon)
        time.sleep(.4)
        if daemon.poll() is not None:
            raise RuntimeError("fixture dnsmasq failed: "+(root/"dnsmasq.log").read_text(errors="replace"))
        for name,(ns,cip) in clients.items():
            marker=root/(name+".bound")
            env=dict(os.environ,NF_MARKER=str(marker))
            # Measured first Offer after 3.018s (dnsmasq ICMP conflict probe).
            # Three 1s attempts gave a nominal 3s client window, shorter than
            # the server probe. Give the lab client 3 x 2s, keeping its 12s
            # outer timeout, normal unicast request flags and every assertion.
            # No firmware/release deadline or conflict protection changes.
            argv=[*ns,shutil.which("udhcpc"),"-i","nf-client","-s",str(hook),
                  "-p",str(root/(name+".pid")),"-f","-q","-n","-t","3","-T","2"]
            # Bounded packet trace confined to this isolated namespace.
            with (root/(name+".trace")).open("wb") as trace, (root/(name+".capture-error")).open("wb") as err:
                capture=subprocess.Popen([shutil.which("tcpdump"),"-i","any","-nn","-e","-l","-c","30",
                    "udp and (port 67 or port 68)"],stdout=trace,stderr=err)
                try:
                    for _ in range(50):
                        if capture.poll() is not None:
                            raise RuntimeError("lab packet capture failed")
                        if "listening on" in (root/(name+".capture-error")).read_text(errors="replace"):
                            break
                        time.sleep(.02)
                    else:
                        raise RuntimeError("lab packet capture not ready")
                    begin=time.monotonic()
                    p=subprocess.run(argv,env=env,timeout=12,capture_output=True)
                    print("LAB DHCP "+name+" elapsed_ms="+str(round((time.monotonic()-begin)*1000))+
                          " return="+str(p.returncode),flush=True)
                finally:
                    stop(capture)
            if (name in pools and (p.returncode!=0 or not marker.is_file())) or (name not in pools and (p.returncode!=1 or marker.exists())):
                failure_evidence(root,name,ns)
                if name in pools and not marker.exists() and p.returncode==1:
                    # Differential only: request DHCP broadcast replies from the
                    # same client. Never replace or pass the original failed case.
                    control=root/(name+".broadcast-bound")
                    env2=dict(env,NF_MARKER=str(control))
                    with (root/(name+".broadcast-trace")).open("wb") as trace, (root/(name+".broadcast-error")).open("wb") as err:
                        cap=subprocess.Popen([shutil.which("tcpdump"),"-i","any","-nn","-e","-l","-c","30",
                            "udp and (port 67 or port 68)"],stdout=trace,stderr=err)
                        try:
                            for _ in range(50):
                                if cap.poll() is not None:
                                    raise RuntimeError("broadcast control capture failed")
                                if "listening on" in (root/(name+".broadcast-error")).read_text(errors="replace"):
                                    break
                                time.sleep(.02)
                            else:
                                raise RuntimeError("broadcast control capture not ready")
                            control_result=subprocess.run([*argv,"-B"],env=env2,timeout=12,capture_output=True)
                        finally:
                            stop(cap)
                    print("LAB CONTROL broadcast return="+str(control_result.returncode)+
                          " bound="+str(control.is_file()),flush=True)
                    if control.is_file():
                        print("LAB CONTROL synthetic lease fields: "+repr(control.read_text().splitlines()),flush=True)
                    print("LAB CONTROL client stderr: "+control_result.stderr.decode(errors="replace"),flush=True)
                    print("LAB CONTROL packet trace: "+(root/(name+".broadcast-trace")).read_text(errors="replace")[-16000:],flush=True)
                    failure_evidence(root,name,ns)
            if name not in pools:
                assert p.returncode==1 and not marker.exists(), (name,p.returncode)
                print("PASS: no DHCP lease on "+name+" (guest="+str(guest)+")",flush=True)
                continue
            assert p.returncode==0 and marker.is_file(),(name,p.stdout,p.stderr)
            lease_ip,mask,gateway,dns,serverid,duration=marker.read_text().splitlines()
            addr,low,high,lease=pools[name]
            assert ipaddress.IPv4Address(low)<=ipaddress.IPv4Address(lease_ip)<=ipaddress.IPv4Address(high)
            assert (mask,gateway,dns,serverid,duration)==("255.255.255.0",addr,addr,addr,str(int(lease[:-1])*3600)),(name,mask,gateway,dns,serverid,duration)
            cip("addr","add",lease_ip+"/24","dev","nf-client")
            cip("route","add","default","via",gateway,"dev","nf-client")
            # An actual local DNS answer over both transports; no upstream DNS.
            for transport in ("+notcp","+tcp"):
                reply=run(*ns,shutil.which("dig"),"@"+dns,"nf-readiness.test.","A",
                          "+short","+time=2","+tries=1",transport).decode().strip()
                assert reply=="192.0.2.42",(name,transport,reply)
            assert daemon.poll() is None
            print("PASS: "+name+" DHCP lease, mask, gateway, DNS, server ID, duration and UDP/TCP DNS (guest="+str(guest)+")",flush=True)
        assert daemon.poll() is None
    assert {x["ifname"] for x in json.loads(ip("-j","link","show"))}=={"lo"}
    assert not json.loads(ip("-j","-4","route","show","table","main"))
def main():
    if len(sys.argv)!=2 or os.geteuid()!=0 or os.stat("/proc/self/ns/net").st_ino==os.stat("/proc/1/ns/net").st_ino:
        raise SystemExit("CI only: separate empty network namespace required")
    assert {x["ifname"] for x in json.loads(ip("-j","link","show"))}=={"lo"}
    assert not json.loads(ip("-j","-4","route","show","table","main"))
    assert all(shutil.which(x) for x in ("dnsmasq","udhcpc","dig","tcpdump","strace"))
    renderer=str(Path(sys.argv[1]).resolve())
    case(renderer,0)
    case(renderer,1)
    print("PASS: real downstream DHCP/DNS protocol lab from rendered pools; no external network",flush=True)
if __name__=="__main__":
    main()
