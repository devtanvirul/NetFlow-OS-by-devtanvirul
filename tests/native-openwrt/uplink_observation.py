"""CI-only IPv4 observation in a disposable Linux network namespace.
Not a production collector; no netifd/PPPoE/IPv6 or activation qualification.
"""
import ctypes
import json
import os
from pathlib import Path
import subprocess
import sys

DEV = "nf-uplink"
IP = "/usr/sbin/ip"
INVALID, CONFLICT, CLEAR = 0, 1, 2

def ip(*args):
    return subprocess.run([IP, *args], check=True, capture_output=True,
                          timeout=10).stdout

def read_snapshot():
    links = json.loads(ip("-j", "-4", "address", "show", "dev", DEV))
    routes = json.loads(ip("-j", "-4", "route", "show", "table", "main", "default"))
    return links, routes

def evaluate(check, snapshot, guest):
    links, routes = snapshot
    if len(links) != 1 or len(routes) != 1:
        return INVALID
    link, route = links[0], routes[0]
    if link.get("ifname") != DEV or "UP" not in link.get("flags", []):
        return INVALID
    addresses = [a for a in link.get("addr_info", []) if a.get("family") == "inet"]
    if len(addresses) != 1:
        return INVALID
    address = addresses[0]
    if (address.get("scope") != "global" or address.get("tentative")
            or address.get("dadfailed") or address.get("deprecated")
            or address.get("valid_life_time") == 0):
        return INVALID
    if (route.get("dst") != "default" or route.get("dev") != DEV
            or route.get("type", "unicast") != "unicast" or "nexthops" in route
            or "linkdown" in route.get("flags", [])):
        return INVALID
    local, prefix, gateway = (address.get("local"), address.get("prefixlen"),
                              route.get("gateway"))
    if not isinstance(local, str) or type(prefix) is not int or not 1 <= prefix <= 32 or not isinstance(gateway, str):
        return INVALID
    return check(local.encode("ascii"), prefix, gateway.encode("ascii"), guest)

def observe(check, guest):
    try:
        first = read_snapshot()
        second = read_snapshot()
        if first != second:
            return INVALID
        return evaluate(check, second, guest)
    except (subprocess.SubprocessError, ValueError, OSError, TypeError, AttributeError, KeyError):
        return INVALID

def native_probe(library):
    native = ctypes.CDLL(str(Path(library).resolve())).nf_observe_uplink_ipv4
    native.argtypes = [ctypes.c_char_p, ctypes.c_int]
    native.restype = ctypes.c_int
    if native(None, 0) != INVALID or native(b"lo", 0) != INVALID or native(b"nonexistent", 0) != INVALID or native(b"nf-uplink", 2) != INVALID:
        raise RuntimeError("native invalid argument accepted")
    return lambda guest: native(DEV.encode("ascii"), guest)

def main():
    # Refuse ordinary host namespace. CI launches unshare --net explicitly.
    if (len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "--native")) or os.geteuid() != 0 or os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino:
        raise SystemExit("CI-only invocation in a separate network namespace")
    # Refuse a namespace with any preexisting external interfaces or routes.
    if {d["ifname"] for d in json.loads(ip("-j", "link", "show"))} != {"lo"}:
        raise SystemExit("namespace is not empty")
    if json.loads(ip("-j", "-4", "route", "show", "table", "main")):
        raise SystemExit("namespace routes are not empty")
    check = ctypes.CDLL(str(Path(sys.argv[1]).resolve())).nf_config_check_uplink_ipv4
    check.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
    check.restype = ctypes.c_int
    probe = native_probe(sys.argv[1]) if len(sys.argv) == 3 else lambda guest: observe(check, guest)
    ip("link", "add", DEV, "type", "dummy")
    ip("link", "set", DEV, "up")
    def reset():
        # A newly created namespace may not have a main IPv4 table yet.
        # Only flush existing defaults; address removal clears connected routes.
        if json.loads(ip("-j", "-4", "route", "show", "table", "main", "default")):
            ip("-4", "route", "flush", "table", "main", "default")
        ip("-4", "address", "flush", "dev", DEV)
        if json.loads(ip("-j", "-4", "route", "show", "table", "main")):
            raise RuntimeError("unexpected residual routes after fixture reset")
    def setup(address, gateway):
        reset()
        ip("address", "add", address, "dev", DEV)
        if gateway:
            ip("route", "add", "default", "via", gateway, "dev", DEV)
    def expect(name, guest, want):
        if probe(guest) != want:
            raise RuntimeError("unexpected observation result: " + name)
        print("PASS: " + name, flush=True)
    expect("missing address and route refused", 0, INVALID)
    setup("198.51.100.2/24", "198.51.100.1")
    expect("observed clear IPv4 subnet", 0, CLEAR)
    ip("address", "add", "198.51.100.3/24", "dev", DEV)
    expect("multiple addresses refused", 0, INVALID)
    setup("192.168.1.2/24", "192.168.1.254")
    expect("observed personal overlap", 0, CONFLICT)
    setup("10.77.30.2/24", "10.77.30.254")
    expect("observed subscriber overlap", 0, CONFLICT)
    setup("10.77.31.2/24", "10.77.31.254")
    expect("observed enabled guest overlap", 1, CONFLICT)
    expect("disabled guest not reserved", 0, CLEAR)
    setup("198.51.100.2/24", None)
    expect("missing default route refused", 0, INVALID)
    ip("route", "add", "default", "dev", DEV)
    expect("gatewayless route refused", 0, INVALID)
    setup("198.51.100.2/24", "198.51.100.1")
    ip("route", "add", "default", "via", "198.51.100.254", "dev", DEV, "metric", "100")
    expect("multiple default routes refused", 0, INVALID)
    setup("198.51.100.2/24", "198.51.100.1")
    ip("link", "add", "nf-other", "type", "dummy")
    ip("link", "set", "nf-other", "up")
    ip("address", "add", "203.0.113.2/24", "dev", "nf-other")
    ip("route", "del", "default", "via", "198.51.100.1", "dev", DEV)
    ip("route", "add", "default", "via", "203.0.113.1", "dev", "nf-other")
    expect("wrong uplink default route refused", 0, INVALID)
    if len(sys.argv) == 3:
        ip("link", "set", DEV, "down")
        expect("native down interface refused", 0, INVALID)
        print("PASS: native read-only observation and invalid argument checks", flush=True)
    print("PASS: eleven isolated kernel IPv4 observation cases; no packets sent", flush=True)

if __name__ == "__main__":
    main()
