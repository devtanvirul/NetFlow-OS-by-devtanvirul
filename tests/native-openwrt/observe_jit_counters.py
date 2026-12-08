"""Read-only QMP JIT counter capture at boundaries of disposable stock boots."""
import json
import re
import socket
import time

COUNTERS = ("TB count", "TB flush count", "TB invalidate count",
            "TLB full flushes", "TLB partial flushes", "TLB elided flushes")

def parse(text):
    result = {}
    for key in COUNTERS:
        found = re.findall(r"(?m)^" + re.escape(key) + r"[ \t]+([0-9]+)[ \t]*\r?$", text)
        if len(found) == 1:
            result[key] = int(found[0])
    if not all(k in result for k in ("TB flush count", "TB invalidate count")):
        raise ValueError("missing JIT counters")
    return result

def sample(path):
    end = time.monotonic() + 3
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        def remaining():
            left = end - time.monotonic()
            if left <= 0:
                raise TimeoutError("QMP deadline")
            sock.settimeout(left)
        remaining()
        sock.connect(str(path))
        buf = bytearray()
        total = 0
        def recv():
            nonlocal total
            while b"\n" not in buf:
                remaining()
                data = sock.recv(4096)
                if not data:
                    raise EOFError("QMP closed")
                total += len(data)
                if total > 32768:
                    raise ValueError("QMP response limit")
                buf.extend(data)
            line, _, rest = buf.partition(b"\n")
            buf[:] = rest
            return json.loads(line)
        def query(ident, cmd, args=None):
            message = {"execute": cmd, "id": ident}
            if args is not None:
                message["arguments"] = args
            remaining()
            sock.sendall(json.dumps(message).encode() + b"\n")
            while True:
                reply = recv()
                if "event" in reply:
                    continue
                if reply.get("id") != ident or "return" not in reply:
                    raise ValueError("invalid QMP response")
                return reply["return"]
        if "QMP" not in recv():
            raise ValueError("missing QMP greeting")
        query("hello", "qmp_capabilities")
        return parse(query("jit", "human-monitor-command", {"command-line": "info jit"}))

def report(path, label):
    try:
        counters = sample(path)
        print("JIT COUNTERS:", label, json.dumps(counters, sort_keys=True), flush=True)
        return counters
    except (OSError, EOFError, ValueError, TypeError, AttributeError) as exc:
        print("JIT COUNTERS UNAVAILABLE:", label, type(exc).__name__, flush=True)
        return None

def selftest():
    assert parse("TB count 30\r\nTB flush count 1\r\nTB invalidate count 7\r\n") == {
        "TB count": 30, "TB flush count": 1, "TB invalidate count": 7}
    for bad in ("", "TB flush count 1", "TB flush count 1\nTB flush count 2\nTB invalidate count 7"):
        try:
            parse(bad)
        except ValueError:
            continue
        raise AssertionError("accepted missing/ambiguous counters")
    print("PASS: JIT counter parser fixtures", flush=True)

if __name__ == "__main__":
    selftest()
