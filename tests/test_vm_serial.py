"""Serial output regression: PTY and guest tty can each add CR."""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]

class SerialOutputTest(unittest.TestCase):
    def test_real_console_boundaries(self):
        src = (ROOT / 'tests/native-openwrt/vm.py').read_text()
        ready = re.search(r"r'([^']*NF_CONSOLE_READY[^']*)'", src).group(1)
        boot = re.search(r"r'([^']*NF_BOOT_ID:[^']*)'", src).group(1)
        uuid = '12345678-1234-1234-1234-123456789abc'
        for sep in ('\n', '\r\n', '\r\r\n'):
            self.assertIsNotNone(re.search(ready, sep+'NF_CONSOLE_READY'+sep))
            self.assertEqual(re.search(boot, sep+'NF_BOOT_ID:'+uuid+sep).group(1), uuid)
        self.assertIsNone(re.search(ready, 'printf "\\nNF_%s\\n" CONSOLE_READY'))
        self.assertIsNone(re.search(boot, 'NF_BOOT_ID:invalid\r\r\n'))
