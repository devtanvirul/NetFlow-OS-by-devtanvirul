"""Parse the complete isolated fixtures; never execute native lab commands."""
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
NATIVE = ROOT / 'tests/native-openwrt'
FIXTURES = ('run.sh', 'stage-audit-regressions.sh', 'vm-guest.sh',
            'stack-guest.sh', 'build-stack-image.sh', 'boot-guard-probe.init',
            'stack-topology.init', 'stack-opennds.init')


def shells():
    yield ('sh',)
    if shutil.which('busybox'):
        yield ('busybox', 'ash')


class NativeFixtureSyntax(unittest.TestCase):
    def test_complete_shell_files(self):
        for path in [*(NATIVE / name for name in FIXTURES), ROOT / 'tests/run_host.sh']:
            for shell in shells():
                with self.subTest(file=path.name, shell=shell):
                    subprocess.run([*shell, '-n', str(path)], check=True, timeout=5)

    def test_embedded_python(self):
        count = 0
        for name in FIXTURES:
            lines = (NATIVE / name).read_text().splitlines()
            for i, line in enumerate(lines):
                match = re.search(r"\bpython3\b.*<<'([A-Za-z0-9_]+)'", line)
                if match:
                    end = lines.index(match[1], i + 1)
                    compile('\n'.join(lines[i+1:end]) + '\n', f'{name}:{i+2}', 'exec')
                    count += 1
        self.assertGreaterEqual(count, 33)

    def test_failed_recovery_must_not_report_ready(self):
        # Execute only the exact local-log assertion, not the native fixture.
        line = 'ready_rc=0; grep -q \'^READY$\' "$tmp/restarted-transaction.log" || ready_rc=$?; [ "$ready_rc" = 1 ]'
        self.assertIn(line, (NATIVE / 'run.sh').read_text().splitlines())
        with tempfile.TemporaryDirectory() as directory:
            log = pathlib.Path(directory) / 'restarted-transaction.log'
            for shell in shells():
                for data, expected in [('RETRY\n', 0), ('RETRY\nREADY\n', 1), (None, 1)]:
                    with self.subTest(shell=shell, data=data):
                        if data is None:
                            log.unlink(missing_ok=True)
                        else:
                            log.write_text(data)
                        result = subprocess.run([*shell, '-ec', 'tmp=$1; ' + line + '; echo passed',
                                                 'test', directory], capture_output=True, text=True, timeout=5)
                        self.assertEqual(result.returncode, expected)
                        self.assertEqual(result.stdout, 'passed\n' if expected == 0 else '')


if __name__ == '__main__':
    unittest.main()
