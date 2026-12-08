"""Isolated watchdog process tests. No actual UCI or network operations."""
import pathlib
import subprocess
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
NAMES = ('network', 'wireless', 'firewall', 'dhcp', 'opennds')


class WatchdogTest(unittest.TestCase):
    def test_recovery_and_deadline(self):
        with tempfile.TemporaryDirectory() as d:
            stage = pathlib.Path(d) / 'stage'
            stage.mkdir(mode=0o700)
            exe = pathlib.Path(d) / 'watchdog'
            subprocess.run(['cc','-std=c99','-Os','-Wall','-Wextra','-Werror','-pedantic',
                            '-DNF_HOST_TEST',f'-DNF_STAGE_DIR="{stage}"','-Isrc',
                            'src/setup_watchdog.c','src/config_journal.c','-o',str(exe)],cwd=ROOT,check=True)
            def write(name, data):
                path=stage/name
                path.write_text(data)
                path.chmod(0o600)
            def pending(deadline):
                for n in NAMES:
                    write('saved.'+n,'old')
                    write(n,'new')
                write('multi.pending',f'{deadline}\n')
            def await_restore(p):
                for _ in range(70):
                    self.assertIsNone(p.poll())
                    if not (stage/'multi.pending').exists():
                        self.assertTrue(all((stage/n).read_text()=='old' for n in NAMES))
                        return
                    time.sleep(.1)
                self.fail('watchdog did not restore')
            pending(int(time.monotonic())+60)
            p=subprocess.Popen([exe])
            try:
                await_restore(p)
                self.assertNotEqual(subprocess.run([exe],timeout=2).returncode,0)
                import fcntl, os
                fd=os.open(stage,os.O_RDONLY|os.O_DIRECTORY)
                try:
                    fcntl.flock(fd,fcntl.LOCK_EX)
                    pending(int(time.monotonic())+3)
                    fcntl.flock(fd,fcntl.LOCK_UN)
                finally:
                    os.close(fd)
                self.assertTrue((stage/'multi.pending').exists())
                await_restore(p)
            finally:
                p.terminate()
                p.wait(timeout=3)
