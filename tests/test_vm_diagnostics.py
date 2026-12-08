"""Offline QMP parser and deadline regression (no QEMU or router required)."""
import json
import pathlib
import socket
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / 'native-openwrt'))
from vm_diagnostics import instruction_bytes, low_ram_pc, snapshot

class QmpDiagnosticTest(unittest.TestCase):
    def test_only_read_only_commands_and_event_handling(self):
        left, right = socket.socketpair()
        with left, right:
            replies = [
                {'QMP': {}}, {'return': {}, 'id': 'hello'},
                {'event': 'RESET'},
                {'return': {'status': 'running'}, 'id': 'status'},
                {'return': 'RIP=0000', 'id': 'registers'},
                {'return': 'RIP=0000 ECX=0001', 'id': 'registers_later'},
            ]
            right.sendall(b''.join(json.dumps(m).encode()+b'\n' for m in replies))
            result = snapshot(left)
            self.assertEqual(result['status'], {'status':'running'})
            self.assertEqual(result['registers'], 'RIP=0000')
            self.assertEqual(result['registers_later'], 'RIP=0000 ECX=0001')
            self.assertGreaterEqual(result['sample_elapsed_ms'], 0)
            left.shutdown(socket.SHUT_WR)
            with right.makefile('rb') as stream:
                commands = [json.loads(line) for line in stream]
            self.assertEqual([c['execute'] for c in commands], ['qmp_capabilities','query-status','human-monitor-command','human-monitor-command'])
            self.assertEqual(commands[-2]['arguments'], {'command-line':'info registers'})
            self.assertEqual(commands[-1]['arguments'], {'command-line':'info registers'})

    def test_deadline_and_bad_greeting(self):
        left, right = socket.socketpair()
        with left, right:
            with self.assertRaises(TimeoutError):
                snapshot(left, timeout=0.02)
            right.sendall(b'{}\n')
            with self.assertRaises(ValueError):
                snapshot(left)

    def test_output_limit(self):
        left, right = socket.socketpair()
        with left, right:
            right.sendall(b'x'*33000)
            with self.assertRaises(ValueError):
                snapshot(left)

    def test_second_sample_timeout_preserves_first(self):
        left, right = socket.socketpair()
        with left, right:
            replies = [{'QMP': {}}, {'return': {}, 'id': 'hello'},
                       {'return': {'status': 'running'}, 'id': 'status'},
                       {'return': 'EIP=0293d01e', 'id': 'registers'}]
            right.sendall(b''.join(json.dumps(m).encode()+b'\n' for m in replies))
            result = snapshot(left, timeout=0.05)
            self.assertEqual(result['registers'], 'EIP=0293d01e')
            self.assertEqual(result['second_sample_error'], 'TimeoutError')
            self.assertNotIn('registers_later', result)


    # Register format from historical integrated job 146142988897. The byte
    # reply in tests is synthetic; no historical instruction dump exists.
    EARLY = ("CPU#0\nEAX=00100000 EBX=00000000 ECX=01188b7a EDX=1ff5bdc0\n"
             "ESI=01288b79 EDI=02188b79 EBP=0007fd9c ESP=0007fd70\n"
             "EIP=0293d01e EFL=00000416 [D---AP-] CPL=0 II=0 A20=1 SMM=0 HLT=0\n"
             "CS =0008 00000000 ffffffff 00cf9a00 DPL=0 CS32 [-R-]\n"
             "CR0=00000011 CR2=00000000 CR3=00000000 CR4=00000000\n"
             "EFER=0000000000000000\n")
    BYTES = ("0x000000000293d01e: 0x00 0x01 0x02 0x03 0x04 0x05 0x06 0x07\n"
             "0x000000000293d026: 0x08 0x09 0x0a 0x0b 0x0c 0x0d 0x0e 0x0f\n")

    def early_exchange(self, later, byte_reply=None, timeout=3):
        left, right = socket.socketpair()
        with left, right:
            replies = [{'QMP': {}}, {'return': {}, 'id': 'hello'},
                       {'return': {'status': 'running'}, 'id': 'status'},
                       {'return': self.EARLY, 'id': 'registers'},
                       {'return': later, 'id': 'registers_later'}]
            if byte_reply is not None:
                replies.append({'return': byte_reply, 'id': 'instruction_bytes'})
            right.sendall(b''.join(json.dumps(m).encode()+b'\n' for m in replies))
            result = snapshot(left, timeout=timeout)
            left.shutdown(socket.SHUT_WR)
            with right.makefile('rb') as stream:
                commands = [json.loads(line) for line in stream]
        return result, commands

    def test_stable_low_ram_instruction_sample(self):
        later = self.EARLY.replace('01188b7a', '01188afd')
        result, commands = self.early_exchange(later, self.BYTES)
        self.assertEqual(result['instruction_sample'],
                         {'address': '0x0293d01e', 'bytes': '000102030405060708090a0b0c0d0e0f'})
        self.assertEqual(result['registers_later'], later)
        self.assertEqual(len(commands), 5)
        self.assertEqual(commands[-1], {'execute': 'human-monitor-command',
                                       'id': 'instruction_bytes',
                                       'arguments': {'command-line': 'xp /16bx 0x0293d01e'}})

    def test_qemu_hmp_crlf_registers(self):
        early = self.EARLY.replace('\n', '\r\n')
        later = early.replace('01188b7a', '01188afd')
        self.assertEqual(low_ram_pc(early), 0x0293d01e)
        self.assertIsNone(low_ram_pc(early + early))
        self.assertIsNone(low_ram_pc(early.replace('CR0=00000011', 'CR0=80000011')))
        self.assertIsNone(low_ram_pc(early.replace('CPU#0', 'CPU#1')))
        self.EARLY = early
        result, commands = self.early_exchange(later, self.BYTES.replace('\n', '\r\n'))
        self.assertEqual(result['instruction_sample'],
                         {'address': '0x0293d01e', 'bytes': '000102030405060708090a0b0c0d0e0f'})
        self.assertEqual(len(commands), 5)
        self.assertEqual(commands[-1]['arguments'], {'command-line': 'xp /16bx 0x0293d01e'})
        result, commands = self.early_exchange(later.replace('0293d01e', '0293d01f'))
        self.assertNotIn('instruction_sample', result)
        self.assertEqual(len(commands), 4)

    def test_unsafe_or_moving_pc_never_requests_memory(self):
        self.assertEqual(low_ram_pc(self.EARLY), 0x0293d01e)
        for old, new in [('CPU#0', 'CPU#1'), ('CR0=00000011', 'CR0=80000011'),
                         ('CR0=00000011', 'CR0=00000010'), ('CS32', 'CS64'),
                         ('CS =0008 00000000', 'CS =0008 00001000'),
                         ('A20=1', 'A20=0'), ('SMM=0', 'SMM=1'),
                         ('EFER=0000000000000000', 'EFER=0000000000000500'),
                         ('0293d01e', '000b8000'), ('0293d01e', '03fffff1'),
                         ('0293d01e', 'ffffffff')]:
            with self.subTest(old=old, new=new):
                self.assertIsNone(low_ram_pc(self.EARLY.replace(old, new)))
        self.assertIsNone(low_ram_pc(self.EARLY + self.EARLY))
        result, commands = self.early_exchange(self.EARLY.replace('0293d01e', '0293d01f'))
        self.assertNotIn('instruction_sample', result)
        self.assertEqual(len(commands), 4)

    def test_qemu_physical_address_format(self):
        actual = self.BYTES.replace('0x000000000293d01e:', '000000000293d01e:').replace(
            '0x000000000293d026:', '000000000293d026:').replace('\n', '\r\n')
        self.assertEqual(instruction_bytes(actual, 0x0293d01e),
                         '000102030405060708090a0b0c0d0e0f')
        result, commands = self.early_exchange(self.EARLY, actual)
        self.assertEqual(result['instruction_sample']['bytes'],
                         '000102030405060708090a0b0c0d0e0f')
        self.assertEqual(len(commands), 5)
        for bad in (actual.replace('000000000293d026:', '000000000293d027:'),
                    actual.replace('000000000293d01e:', '293d01e:'),
                    actual.replace('0x00', '0x000'),
                    '000000000293d01e: Cannot access memory\r\n'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                instruction_bytes(bad, 0x0293d01e)

    def test_instruction_response_validation(self):
        self.assertEqual(instruction_bytes(self.BYTES, 0x0293d01e),
                         '000102030405060708090a0b0c0d0e0f')
        for bad in (None, 'invalid address', self.BYTES.splitlines()[0],
                    self.BYTES.replace('0293d026', '0293d027'),
                    self.BYTES.rstrip() + ' 0xff\n'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                instruction_bytes(bad, 0x0293d01e)
        result, commands = self.early_exchange(self.EARLY, 'invalid address')
        self.assertEqual(result['instruction_sample_error'], 'ValueError')
        self.assertEqual(result['registers_later'], self.EARLY)
        self.assertEqual(len(commands), 5)

    def test_instruction_timeout_preserves_both_samples(self):
        result, commands = self.early_exchange(self.EARLY, timeout=0.5)
        self.assertEqual(result['instruction_sample_error'], 'TimeoutError')
        self.assertEqual(result['registers'], self.EARLY)
        self.assertEqual(result['registers_later'], self.EARLY)
        self.assertEqual(len(commands), 5)
