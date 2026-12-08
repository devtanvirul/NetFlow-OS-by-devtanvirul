"""Off-router real crypto and local-console provisioning regression."""
import os
import pathlib
import pty
import re
import select
import termios
import shutil
import sqlite3
import subprocess
import tempfile
import time
import unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]

class Provision(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=pathlib.Path(self.tmp.name)
        self.state=self.root/'state'
        self.state.mkdir(mode=0o700)
        self.db=self.state/'netflow.sqlite'
        with sqlite3.connect(self.db) as d:
            for m in sorted((ROOT/'db').glob('00*.sql')): d.executescript(m.read_text())
        self.db.chmod(0o600)
        self.exe=self.root/'provision'
        subprocess.run(['cc','-std=c99','-Os','-Wall','-Wextra','-Werror','-pedantic',
                        '-DNF_HOST_TEST',f'-DNF_STATE_DIR="{self.state}"',f'-DNF_INTEGRATION_DIR="{ROOT / "integration/openwrt"}"','-Isrc',
                        'src/provision.c','src/auth.c','-lsqlite3','-lcrypto','-o',self.exe],cwd=ROOT,check=True)
    def call(self,*args,**kwargs):
        return subprocess.run([self.exe,*args],capture_output=True,**kwargs)
    def test_unique_idempotent_and_valid(self):
        a=self.call('--identity')
        self.assertEqual(a.returncode,0,a.stderr)
        d=self.state/'identity'
        first={p.name:p.read_bytes() for p in d.iterdir()}
        self.assertEqual(set(first),{'admin.crt','admin.key','fas.key'})
        self.assertEqual(d.stat().st_mode&0o777,0o700)
        for p in d.iterdir():self.assertEqual(p.stat().st_mode&0o777,0o600)
        self.assertRegex(first['fas.key'],rb'^[0-9a-f]{64}\n$')
        self.assertEqual(self.call('--identity').stdout,a.stdout)
        self.assertEqual(self.call('--check').returncode,0)
        self.assertEqual({p.name:p.read_bytes() for p in d.iterdir()},first)
        cert=subprocess.check_output(['openssl','x509','-inform','DER','-in',d/'admin.crt','-noout','-checkip','192.168.1.1'])
        self.assertIn(b'does match',cert)
        shutil.rmtree(d)
        self.assertEqual(self.call('--identity').returncode,0)
        for name,value in first.items():self.assertNotEqual((d/name).read_bytes(),value)
        self.assertFalse((self.state/'release-enabled').exists())
    def test_corrupt_identity_never_replaced(self):
        self.assertEqual(self.call('--identity').returncode,0)
        p=self.state/'identity'/'fas.key'
        p.write_bytes(b'broken')
        self.assertNotEqual(self.call('--identity').returncode,0)
        self.assertEqual(p.read_bytes(),b'broken')
    def test_symlink_refused(self):
        target=self.root/'elsewhere';target.mkdir(mode=0o700)
        (self.state/'identity').symlink_to(target,target_is_directory=True)
        self.assertNotEqual(self.call('--identity').returncode,0)
        self.assertEqual(list(target.iterdir()),[])
    def test_non_tty_credentials_refused(self):
        self.assertEqual(self.call('--identity').returncode,0)
        self.assertNotEqual(self.call('--admin','owner',input=b'fixture-password-123\nfixture-password-123\n').returncode,0)
        self.assertNotEqual(self.call('--ready').returncode,0)
    def test_console_password_and_one_time_bootstrap(self):
        self.assertEqual(self.call('--identity').returncode,0)
        master,slave=pty.openpty()
        proc=subprocess.Popen([self.exe,'--admin','owner'],stdin=slave,stdout=slave,stderr=slave)
        output=b''
        def wait_for(needle):
            nonlocal output
            end=time.monotonic()+5
            while needle not in output and time.monotonic()<end:
                if select.select([master],[],[],0.1)[0]:output+=os.read(master,4096)
            self.assertIn(needle,output)
        try:
            wait_for(b'New password')
            os.write(master,b'fixture-password-123\n')
            wait_for(b'Repeat password')
            os.write(master,b'fixture-password-123\n')
            self.assertEqual(proc.wait(timeout=10),0)
            self.assertNotIn(b'fixture-password-123',output)
            self.assertTrue(termios.tcgetattr(slave)[3]&termios.ECHO)
        finally:
            if proc.poll() is None:proc.kill();proc.wait()
            os.close(master)
            os.close(slave)
        self.assertEqual(self.call('--ready').returncode,0)
        with sqlite3.connect(self.db) as d:
            self.assertEqual(d.execute('select username,length(salt),length(verifier) from admin_credentials').fetchone(),('owner',16,32))
        self.assertNotEqual(self.call('--admin','other').returncode,0)

    def test_private_disabled_nds_config(self):
        self.assertEqual(self.call('--identity').returncode,0)
        p=self.state/'opennds.disabled'
        self.assertNotEqual(self.call('--check-nds').returncode,0)
        self.assertFalse(p.exists())
        a=self.call('--stage-nds')
        self.assertEqual(a.returncode,0,a.stderr)
        self.assertEqual(a.stdout,b'')
        self.assertEqual(self.call('--check-nds').returncode,0)
        data=p.read_bytes()
        key=(self.state/'identity'/'fas.key').read_bytes().strip()
        self.assertIn(b"option enabled '0'",data)
        self.assertIn(b"option faskey '"+key+b"'",data)
        self.assertEqual(p.stat().st_mode&0o777,0o600)
        self.assertEqual(self.call('--stage-nds').returncode,0)
        self.assertEqual(p.read_bytes(),data)
        p.write_bytes(b'changed')
        self.assertNotEqual(self.call('--stage-nds').returncode,0)
        self.assertEqual(p.read_bytes(),b'changed')
