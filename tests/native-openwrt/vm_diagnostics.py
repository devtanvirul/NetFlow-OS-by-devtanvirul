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
    if re.findall(r'(?m)^CPU#(\d+)[ \t]*$', registers) != ['0']:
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


def snapshot(sock, timeout=3, include_instruction=True):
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
    if include_instruction and pc is not None and pc == low_ram_pc(result.get('registers_later')):
        try:
            raw = query('instruction_bytes', 'human-monitor-command',
                        {'command-line': f'xp /16bx 0x{pc:08x}'})
            result['instruction_sample'] = {'address': f'0x{pc:08x}',
                                            'bytes': instruction_bytes(raw, pc)}
        except (OSError, ValueError, EOFError, TypeError, AttributeError) as exc:
            result['instruction_sample_error'] = type(exc).__name__
    return result

def serial_classification(buffer):
    """Classify the most recent recognized marker, never return guest text."""
    if not isinstance(buffer, str):
        return 'unavailable'
    # Only the tail is inspected; no guest text is ever returned or exported.
    # Strip terminal CSI/OSC sequences before matching fixed boot markers.
    # A consumed or truncated pexpect buffer is not proof of absence.
    buffer = buffer[-65536:]
    buffer = re.sub(r'\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)', '', buffer)
    buffer = re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]', '', buffer)
    markers = (
        (r'GNU GRUB|GRUB version', 'bootloader menu'),
        (r"Booting\s+[\x27\x22]?\s*OpenWrt", 'bootloader handoff'),
        (r'Linux version [0-9]', 'kernel output'),
        (r'Please press Enter to activate this console', 'console activation'),
    )
    latest = (-1, 'no recognized marker')
    for pattern, label in markers:
        for match in re.finditer(pattern, buffer):
            if match.start() > latest[0]:
                latest = (match.start(), label)
    return latest[1]


def cpu_mode_classification(registers):
    """Classify control-register state only; never emit register values."""
    if not isinstance(registers, str):
        return 'unavailable'
    def field(name, width):
        values = re.findall(r'\b'+name+r'=([0-9a-fA-F]{'+str(width)+r'})(?=\s|$)', registers)
        return int(values[0], 16) if len(values) == 1 else None
    cr0, efer = field('CR0', 8), field('EFER', 16)
    if cr0 is None or efer is None:
        return 'unavailable'
    if not cr0 & 1:
        return 'real mode'
    if not cr0 & 0x80000000:
        return 'protected paging off'
    if efer & 0x400:
        return 'long mode active'
    return 'protected paging on'


def progress_classification(first, later):
    """Fixed categories only; no register value, memory or address export."""
    a, b = low_ram_pc(first), low_ram_pc(later)
    if a is None or b is None:
        return 'outside guard or unavailable'
    if a != b:
        return 'early PC changed'
    if a != 0x0293d01e:
        return 'other repeated early PC'
    def triple(registers):
        out = []
        for key in ('ECX', 'ESI', 'EDI'):
            found = re.findall(r'\b'+key+r'=([0-9a-fA-F]{8})(?=\s|$)', registers)
            if len(found) != 1:
                return None
            out.append(int(found[0], 16))
        return out
    x, y = triple(first), triple(later)
    if x is None or y is None:
        return 'known PC progress unavailable'
    delta = [i-j for i,j in zip(x,y)]
    if delta[0] > 0 and delta[0] == delta[1] == delta[2]:
        return 'known PC equal backward progress'
    if delta == [0,0,0]:
        return 'known PC unchanged counters'
    return 'known PC other counter change'


def report(path):
    """Public CI: fixed classifications only, no candidate memory reads."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(1)
            sock.connect(str(path))
            result = snapshot(sock, include_instruction=False)
            status = result.get('status')
            state = status.get('status') if isinstance(status, dict) else None
            if state not in ('running', 'paused', 'shutdown', 'prelaunch'):
                state = 'other'
            print('QMP state: ' + state, flush=True)
            print('QMP mode first: '+cpu_mode_classification(result.get('registers')), flush=True)
            print('QMP mode later: '+cpu_mode_classification(result.get('registers_later')), flush=True)
            print('QMP progress: '+progress_classification(result.get('registers'),
                  result.get('registers_later')), flush=True)
    except (OSError, ValueError, EOFError, TypeError, AttributeError):
        print('QMP diagnostic unavailable', flush=True)
