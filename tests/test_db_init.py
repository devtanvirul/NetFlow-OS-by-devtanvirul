"""Compile and exercise the real initializer, with disposable paths only."""
import pathlib
import shutil
import sqlite3
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]

class FirstBoot(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        self.state = self.root / 'state'
        self.db = self.state / 'netflow.sqlite'
        self.schema = self.root / 'schema'
        shutil.copytree(ROOT / 'db', self.schema)
        self.exe = self.root / 'init'
        subprocess.run(['cc','-std=c99','-Os','-Wall','-Wextra','-Werror','-pedantic',
                        '-DNF_HOST_TEST',f'-DNF_STATE_DIR="{self.state}"',
                        f'-DNF_SCHEMA_DIR="{self.schema}"',str(ROOT/'src/db_init.c'),
                        '-lsqlite3','-o',str(self.exe)],check=True)
    def invoke(self):
        return subprocess.run([self.exe],capture_output=True).returncode
    def test_fresh_and_idempotent(self):
        self.assertEqual(self.invoke(),0)
        self.assertEqual(self.state.stat().st_mode&0o777,0o700)
        self.assertEqual(self.db.stat().st_mode&0o777,0o600)
        with sqlite3.connect(self.db) as d:
            self.assertEqual(d.execute('pragma user_version').fetchone(),(5,))
            self.assertEqual(d.execute("SELECT count(*) FROM sqlite_master WHERE name='setup_audit_outcome_idx' AND type='index'").fetchone(),(1,))
            self.assertEqual(d.execute("SELECT count(*) FROM sqlite_master WHERE name='setup_generation_audit_idx' AND type='index'").fetchone(),(1,))
            self.assertEqual(d.execute('SELECT grace_title,grace_message FROM portal_settings').fetchone(),('',''))
            self.assertEqual(d.execute('select * from accounting_settings').fetchone(),(1,15,60))
            self.assertEqual(d.execute('select * from business_settings').fetchone(),(1,'NetFlow OS','#c2410c','',0))
            self.assertEqual(d.execute('select count(*) from admin_credentials').fetchone(),(0,))
            d.execute("insert into customers(name,kind) values('Fixture','free')")
        before=self.db.read_bytes()
        self.assertEqual(self.invoke(),0)
        self.assertEqual(self.db.read_bytes(),before)
    def test_failed_migration_no_publication(self):
        (self.schema/'004_auth.sql').write_text('BEGIN; INVALID;')
        self.assertNotEqual(self.invoke(),0)
        self.assertFalse(self.db.exists())
        self.assertEqual(list(self.state.iterdir()),[])
        shutil.copyfile(ROOT/'db/004_auth.sql',self.schema/'004_auth.sql')
        self.assertEqual(self.invoke(),0)
    def test_corrupt_existing_preserved(self):
        self.state.mkdir(mode=0o700)
        self.db.write_bytes(b'not sqlite')
        self.db.chmod(0o600)
        self.assertNotEqual(self.invoke(),0)
        self.assertEqual(self.db.read_bytes(),b'not sqlite')
    def test_unsafe_paths(self):
        other=self.root/'other'
        other.mkdir(mode=0o700)
        self.state.symlink_to(other,target_is_directory=True)
        self.assertNotEqual(self.invoke(),0)
        self.state.unlink()
        self.state.mkdir(mode=0o755)
        self.assertNotEqual(self.invoke(),0)
        self.state.chmod(0o700)
        target=other/'file'
        target.write_bytes(b'keep')
        self.db.symlink_to(target)
        self.assertNotEqual(self.invoke(),0)
        self.assertEqual(target.read_bytes(),b'keep')
    def test_concurrent(self):
        a=subprocess.Popen([self.exe],stderr=subprocess.PIPE)
        b=subprocess.Popen([self.exe],stderr=subprocess.PIPE)
        a.communicate(timeout=10);b.communicate(timeout=10)
        self.assertEqual((a.returncode,b.returncode),(0,0))
        self.assertEqual(list(self.state.iterdir()),[self.db])
    def test_old_schema_not_upgraded(self):
        self.assertEqual(self.invoke(),0)
        with sqlite3.connect(self.db) as d:d.execute('drop table accounting_settings')
        before=self.db.read_bytes()
        self.assertNotEqual(self.invoke(),0)
        self.assertEqual(self.db.read_bytes(),before)

    def test_stale_unpublished_temporary_file(self):
        self.state.mkdir(mode=0o700)
        orphan=self.state/'.init-orphan'
        orphan.write_bytes(b'partial')
        self.assertEqual(self.invoke(),0)
        self.assertEqual(orphan.read_bytes(),b'partial')
        self.assertEqual(self.invoke(),0)

    def test_legacy_v5_generation_index_not_auto_added(self):
        self.assertEqual(self.invoke(),0)
        with sqlite3.connect(self.db) as d:
            d.execute('DROP INDEX setup_generation_audit_idx')
            d.execute("INSERT INTO customers(name,kind) VALUES('Existing fixture','free')")
        before=self.db.read_bytes()
        self.assertEqual(self.invoke(),0)
        self.assertEqual(self.db.read_bytes(),before)
        with sqlite3.connect(self.db) as d:
            self.assertEqual(d.execute('PRAGMA user_version').fetchone(),(5,))
            self.assertEqual(d.execute("SELECT count(*) FROM sqlite_master WHERE name='setup_generation_audit_idx'").fetchone(),(0,))
