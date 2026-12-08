"""Bounded read-only QMP diagnostics for a disposable NIC-less guest."""
import json
import re
import socket
import time

def low_ram_pc(registers):
    """Recognize only the flat 32-bit early-boot state of the fixed x86 lab.

    With paging off and CS base zero, EIP is the physical address. Restrict
    reads to 16–64 MiB of the lab's 512 MiB RAM, away from legacy I/O holes.
    This is not a generic debugger or a memory dump of guest data.
    """
    if not isinstance(registers, str):
        return None
    # QEMU HMP monitor_puts_locked emits CRLF, even when returned via QMP.
    # Normalize only CRLF; do not relax CPU, mode, address or two-sample gates.
    registers = registers.replace('\r\n', '\n')
    if re.findall(r'(?m)^CPU#(\d+)[ \t]*
        return None
    eip = re.findall(r'\bEIP=([0-9a-fA-F]{8})(?=\s|$)', registers)
    cr0 = re.findall(r'\bCR0=([0-9a-fA-F]{8})(?=\s|$)', registers)
    if len(eip) != 1 or len(cr0) != 1:
        return None
    if int(cr0[0], 16) & 0x80000001 != 1:
        return None
    if not re.search(r'(?mi)^CS[ \t]*=[0-9a-f]{4}[ \t]+00000000[ \t]+ffffffff[ \t]+[0-9a-f]{8}[^\n]*\bCS32\b', registers):
        return None
    if not all(re.search(pattern, registers) for pattern in
               (r'\bA20=1\b', r'\bSMM=0\b', r'\bEFER=0000000000000000\b')):
        return None
    pc = int(eip[0], 16)
    return pc if 0x01000000 <= pc <= 0x04000000 - 16 else None


def instruction_bytes(reply, pc):
    """Accept only an exact contiguous 16-byte HMP hex response."""
    if not isinstance(reply, str):
        raise ValueError("invalid instruction sample")
    data = bytearray()
    for line in reply.splitlines():
        m = re.fullmatch(r'[ \t]*0x([0-9a-fA-F]{1,16}):[ \t]+((?:0x[0-9a-fA-F]{2}[ \t]*)+)', line)
        if not m or int(m[1], 16) != pc + len(data):
            raise ValueError("invalid instruction sample address")
        data.extend(int(value, 16) for value in re.findall(r'0x([0-9a-fA-F]{2})', m[2]))
        if len(data) > 16:
            raise ValueError("instruction sample too large")
    if len(data) != 16:
        raise ValueError("short instruction sample")
    return data.hex()


def snapshot(sock, timeout=3):
    end = time.monotonic() + timeout
    buf = bytearray()
    received = 0

    def remaining():
        left = end - time.monotonic()
        if left <= 0:
            raise TimeoutError("QMP diagnostic deadline")
        sock.settimeout(left)

    def message():
        nonlocal received
        while b'\n' not in buf:
            remaining()
            chunk = sock.recv(4096)
            if not chunk:
                raise EOFError("QMP disconnected")
            received += len(chunk)
            if received > 32768:
                raise ValueError("QMP diagnostic output limit")
            buf.extend(chunk)
        line, _, rest = buf.partition(b'\n')
        buf[:] = rest
        return json.loads(line)

    def query(ident, command, arguments=None):
        request = dict(execute=command, id=ident)
        if arguments is not None:
            request['arguments'] = arguments
        remaining()
        sock.sendall(json.dumps(request).encode() + b'\n')
        while True:
            remaining()
            reply = message()
            if 'event' in reply:
                continue
            if reply.get('id') != ident or 'return' not in reply:
                raise ValueError("unexpected QMP response")
            return reply['return']

    if 'QMP' not in message():
        raise ValueError("missing QMP greeting")
    query('hello', 'qmp_capabilities')
    status = query('status', 'query-status')
    registers = query('registers', 'human-monitor-command',
                      {'command-line': 'info registers'})
    # Same bounded diagnostic budget; a second observation distinguishes a
    # stationary instruction pointer from progress in a repeated instruction.
    sampled = time.monotonic()
    result = {'status': status, 'registers': registers}
    try:
        time.sleep(max(0, min(0.2, end - time.monotonic())))
        result['registers_later'] = query('registers_later', 'human-monitor-command',
                                         {'command-line': 'info registers'})
        result['sample_elapsed_ms'] = round((time.monotonic() - sampled) * 1000)
    except (OSError, ValueError, EOFError, TypeError, AttributeError) as exc:
        result['second_sample_error'] = type(exc).__name__
    # Diagnostic only after the original console timeout. Two stable samples
    # must agree; the guest keeps running, so bytes are best-effort evidence.
    pc = low_ram_pc(registers)
    if pc is not None and pc == low_ram_pc(result.get('registers_later')):
        try:
            raw = query('instruction_bytes', 'human-monitor-command',
                        {'command-line': f'xp /16bx 0x{pc:08x}'})
            result['instruction_sample'] = {'address': f'0x{pc:08x}',
                                            'bytes': instruction_bytes(raw, pc)}
        except (OSError, ValueError, EOFError, TypeError, AttributeError) as exc:
            result['instruction_sample_error'] = type(exc).__name__
    return result

def report(path):
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(1)
            sock.connect(str(path))
            result = snapshot(sock)
            print('QEMU read-only status:', result['status'], flush=True)
            print('QEMU CPU registers:', str(result['registers'])[:6000], flush=True)
            if 'registers_later' in result:
                print('QEMU CPU registers later (elapsed ms):', result['sample_elapsed_ms'],
                      str(result['registers_later'])[:6000], flush=True)
            else:
                print('QMP second sample unavailable:', result['second_sample_error'], flush=True)
            if 'instruction_sample' in result:
                print('QEMU candidate instruction bytes (running guest):', result['instruction_sample'], flush=True)
            elif 'instruction_sample_error' in result:
                print('QMP instruction sample unavailable:', result['instruction_sample_error'], flush=True)
    except (OSError, ValueError, EOFError, TypeError, AttributeError) as exc:
        print('QMP diagnostic unavailable:', type(exc).__name__, flush=True)
, registers) != ['0']:
        return None
    eip = re.findall(r'\bEIP=([0-9a-fA-F]{8})(?=\s|$)', registers)
    cr0 = re.findall(r'\bCR0=([0-9a-fA-F]{8})(?=\s|$)', registers)
    if len(eip) != 1 or len(cr0) != 1:
        return None
    if int(cr0[0], 16) & 0x80000001 != 1:
        return None
    if not re.search(r'(?mi)^CS[ \t]*=[0-9a-f]{4}[ \t]+00000000[ \t]+ffffffff[ \t]+[0-9a-f]{8}[^\n]*\bCS32\b', registers):
        return None
    if not all(re.search(pattern, registers) for pattern in
               (r'\bA20=1\b', r'\bSMM=0\b', r'\bEFER=0000000000000000\b')):
        return None
    pc = int(eip[0], 16)
    return pc if 0x01000000 <= pc <= 0x04000000 - 16 else None


def instruction_bytes(reply, pc):
    """Accept only an exact contiguous 16-byte HMP hex response."""
    if not isinstance(reply, str):
        raise ValueError("invalid instruction sample")
    data = bytearray()
    for line in reply.splitlines():
        m = re.fullmatch(r'[ \t]*0x([0-9a-fA-F]{1,16}):[ \t]+((?:0x[0-9a-fA-F]{2}[ \t]*)+)', line)
        if not m or int(m[1], 16) != pc + len(data):
            raise ValueError("invalid instruction sample address")
        data.extend(int(value, 16) for value in re.findall(r'0x([0-9a-fA-F]{2})', m[2]))
        if len(data) > 16:
            raise ValueError("instruction sample too large")
    if len(data) != 16:
        raise ValueError("short instruction sample")
    return data.hex()


def snapshot(sock, timeout=3):
    end = time.monotonic() + timeout
    buf = bytearray()
    received = 0

    def remaining():
        left = end - time.monotonic()
        if left <= 0:
            raise TimeoutError("QMP diagnostic deadline")
        sock.settimeout(left)

    def message():
        nonlocal received
        while b'\n' not in buf:
            remaining()
            chunk = sock.recv(4096)
            if not chunk:
                raise EOFError("QMP disconnected")
            received += len(chunk)
            if received > 32768:
                raise ValueError("QMP diagnostic output limit")
            buf.extend(chunk)
        line, _, rest = buf.partition(b'\n')
        buf[:] = rest
        return json.loads(line)

    def query(ident, command, arguments=None):
        request = dict(execute=command, id=ident)
        if arguments is not None:
            request['arguments'] = arguments
        remaining()
        sock.sendall(json.dumps(request).encode() + b'\n')
        while True:
            remaining()
            reply = message()
            if 'event' in reply:
                continue
            if reply.get('id') != ident or 'return' not in reply:
                raise ValueError("unexpected QMP response")
            return reply['return']

    if 'QMP' not in message():
        raise ValueError("missing QMP greeting")
    query('hello', 'qmp_capabilities')
    status = query('status', 'query-status')
    registers = query('registers', 'human-monitor-command',
                      {'command-line': 'info registers'})
    # Same bounded diagnostic budget; a second observation distinguishes a
    # stationary instruction pointer from progress in a repeated instruction.
    sampled = time.monotonic()
    result = {'status': status, 'registers': registers}
    try:
        time.sleep(max(0, min(0.2, end - time.monotonic())))
        result['registers_later'] = query('registers_later', 'human-monitor-command',
                                         {'command-line': 'info registers'})
        result['sample_elapsed_ms'] = round((time.monotonic() - sampled) * 1000)
    except (OSError, ValueError, EOFError, TypeError, AttributeError) as exc:
        result['second_sample_error'] = type(exc).__name__
    # Diagnostic only after the original console timeout. Two stable samples
    # must agree; the guest keeps running, so bytes are best-effort evidence.
    pc = low_ram_pc(registers)
    if pc is not None and pc == low_ram_pc(result.get('registers_later')):
        try:
            raw = query('instruction_bytes', 'human-monitor-command',
                        {'command-line': f'xp /16bx 0x{pc:08x}'})
            result['instruction_sample'] = {'address': f'0x{pc:08x}',
                                            'bytes': instruction_bytes(raw, pc)}
        except (OSError, ValueError, EOFError, TypeError, AttributeError) as exc:
            result['instruction_sample_error'] = type(exc).__name__
    return result

def report(path):
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(1)
            sock.connect(str(path))
            result = snapshot(sock)
            print('QEMU read-only status:', result['status'], flush=True)
            print('QEMU CPU registers:', str(result['registers'])[:6000], flush=True)
            if 'registers_later' in result:
                print('QEMU CPU registers later (elapsed ms):', result['sample_elapsed_ms'],
                      str(result['registers_later'])[:6000], flush=True)
            else:
                print('QMP second sample unavailable:', result['second_sample_error'], flush=True)
            if 'instruction_sample' in result:
                print('QEMU candidate instruction bytes (running guest):', result['instruction_sample'], flush=True)
            elif 'instruction_sample_error' in result:
                print('QMP instruction sample unavailable:', result['instruction_sample_error'], flush=True)
    except (OSError, ValueError, EOFError, TypeError, AttributeError) as exc:
        print('QMP diagnostic unavailable:', type(exc).__name__, flush=True)
