"""Exercise only isolated fixture assertions, never the native lab itself."""
import pathlib
import re
import shutil
import subprocess
import unittest

NATIVE = pathlib.Path(__file__).resolve().parent / 'native-openwrt'
CASES = {
    'run.sh': ('inet nf_tx_guard', 'bridge nf_tx_guard_l2'),
    'vm-guest.sh': ('inet nf_tx_guard', 'bridge nf_tx_guard_l2'),
    'stack-guest.sh': ('inet nf_boot', 'inet nds_filter'),
}


def shells():
    yield ('sh',)
    if shutil.which('busybox'):
        yield ('busybox', 'ash')


class NativeGuardAbsence(unittest.TestCase):
    def test_guard_absence_requires_successful_listing(self):
        for name, targets in CASES.items():
            source = (NATIVE / name).read_text()
            match = re.search(r'^nft_table_absent\(\)\{\n.*?^\}', source, re.M | re.S)
            self.assertIsNotNone(match, name)
            helper = match[0]
            for target in targets:
                self.assertIn('nft_table_absent ' + target, source)
                family, table = target.split()
                for shell in shells():
                    for listing, nft_rc, grep_error, expected in (
                        ('table inet fw4\n', 0, False, 0),
                        ('', 0, False, 0),
                        ('table ' + target + '\n', 0, False, 1),
                        ('table ' + target + '_other\n', 0, False, 0),
                        ('table ip ' + table + '\n', 0, False, 0),
                        ('', 1, False, 1),
                        ('table inet fw4\n', 2, False, 1),
                        ('table inet fw4\n', 0, True, 1),
                    ):
                        with self.subTest(file=name, target=target, shell=shell,
                                          listing=listing, nft_rc=nft_rc, grep_error=grep_error):
                            stub = ('nft(){ [ "$*" = "list tables" ] || return 99; '
                                    'printf "%s" "$listing"; return "$nft_rc"; }\n')
                            if grep_error:
                                stub += 'grep(){ return 2; }\n'
                            script = ('listing=$1; nft_rc=$2; shift 2\n' + stub + helper +
                                      '\nnft_table_absent "$@"\necho passed\n')
                            result = subprocess.run([*shell, '-ec', script, 'test', listing,
                                                     str(nft_rc), family, table],
                                                    capture_output=True, text=True, timeout=5)
                            self.assertEqual(result.returncode, expected)
                            self.assertEqual(result.stdout, 'passed\n' if expected == 0 else '')


if __name__ == '__main__':
    unittest.main()
