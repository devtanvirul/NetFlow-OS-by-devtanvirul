"""Exercise only synthetic off-router snapshots."""
import pathlib
import sqlite3
import subprocess
import sys
import tempfile
import unittest

ROOT=pathlib.Path(__file__).resolve().parents[1]

class AuditSnapshot(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=pathlib.Path(self.tmp.name)
        self.src=self.root/'legacy.sqlite'
        self.dst=self.root/'indexed.sqlite'
        with sqlite3.connect(self.src) as db:
            for p in sorted((ROOT/'db').glob('00*.sql')):
                if p.name.startswith(('008_', '009_')):
                    continue
                db.executescript(p.read_text())
            db.execute("INSERT INTO admin_audit(actor,action,subject,recorded_at) VALUES('fixture','setup_apply_intent',?,1)",('a'*64,))
        db.close()
        self.src.chmod(0o600)

    def invoke(self):
        return subprocess.run([sys.executable,str(ROOT/'scripts/upgrade_audit_snapshot.py'),
                               '--offline-snapshot',str(self.src),str(self.dst)],
                              capture_output=True,timeout=10)

    def test_copy_and_no_clobber(self):
        before=self.src.read_bytes()
        self.assertEqual(self.invoke().returncode,0)
        self.assertEqual(self.src.read_bytes(),before)
        self.assertEqual(self.dst.stat().st_mode&0o777,0o600)
        with sqlite3.connect(self.dst) as db:
            self.assertEqual(db.execute('PRAGMA user_version').fetchone(),(5,))
            self.assertEqual(db.execute('SELECT actor,action,subject FROM admin_audit').fetchall(),[('fixture','setup_apply_intent','a'*64)])
            self.assertEqual(db.execute("SELECT count(*) FROM sqlite_master WHERE type='index' AND name IN ('setup_audit_outcome_idx','setup_generation_audit_idx')").fetchone(),(2,))
        db.close()
        output=self.dst.read_bytes()
        self.assertNotEqual(self.invoke().returncode,0)
        self.assertEqual(self.dst.read_bytes(),output)
        self.assertEqual(self.src.read_bytes(),before)

    def test_large_snapshot_preserves_all_tables_and_existing_schema(self):
        with sqlite3.connect(self.src) as db:
            db.executescript("""
                INSERT INTO customers(id,name,kind,fee_minor,anchor_day,cycle_end,contact)
                  VALUES(1,'Synthetic monthly','monthly',120000,15,'2030-01-15','fixture');
                INSERT INTO devices VALUES('02:00:00:00:00:01',1,'approved');
                INSERT INTO payments(id,customer_id,request_key,amount_minor,method,recorded_at)
                  VALUES(1,1,'fixture-payment',120000,'cash',1);
                INSERT INTO ledger_events(customer_id,request_key,payload,kind,recorded_at,charge_minor,receipt_minor,method,balance_before,balance_after,end_before,end_after)
                  VALUES(1,'fixture-ledger','{}','renew',1,120000,120000,'cash',0,0,'2029-12-15','2030-01-15');
                INSERT INTO usage_buckets VALUES(1,'day','2030-01-01',123456,7890);
                INSERT INTO usage_checkpoints VALUES(1,1,1893456000,7890,123456);
                INSERT INTO admin_sessions VALUES(zeroblob(32),'fixture','admin',1893456000,1);
                INSERT INTO admin_credentials(singleton,username,salt,verifier) VALUES(1,'fixture',zeroblob(16),zeroblob(32));
                UPDATE accounting_settings SET collection_seconds=10,checkpoint_seconds=120;
                UPDATE business_settings SET brand_name='Synthetic billing',accent='#123456',default_fee_minor=120000;
                WITH RECURSIVE seq(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM seq WHERE x<400000)
                  INSERT INTO admin_audit(actor,action,subject,recorded_at) SELECT 'fixture','login','fixture',1 FROM seq;
            """)
            db.execute("INSERT INTO admin_audit(actor,action,subject,recorded_at) VALUES('fixture','setup_generation_intent',?,1)",('a'*64+':'+ 'b'*64,))
        db.close()
        before=self.src.read_bytes()
        self.assertEqual(self.invoke().returncode,0)
        self.assertEqual(self.src.read_bytes(),before)
        with sqlite3.connect(self.dst) as db:
            db.execute('ATTACH DATABASE ? AS original',(str(self.src),))
            self.assertEqual(db.execute('PRAGMA user_version').fetchone(),(5,))
            self.assertEqual(db.execute('PRAGMA integrity_check').fetchall(),[('ok',)])
            self.assertEqual(db.execute('PRAGMA foreign_key_check').fetchall(),[])
            self.assertEqual(db.execute('SELECT count(*) FROM main.admin_audit').fetchone(),(400002,))
            tables=db.execute("SELECT name FROM original.sqlite_master WHERE type='table' ORDER BY name").fetchall()
            self.assertEqual(len(tables),11)
            for (name,) in tables:
                quoted='"'+name.replace('"','""')+'"'
                for left,right in (('main','original'),('original','main')):
                    self.assertEqual(db.execute(f'SELECT count(*) FROM (SELECT * FROM {left}.{quoted} EXCEPT SELECT * FROM {right}.{quoted})').fetchone(),(0,))
                self.assertEqual(db.execute(f'SELECT count(*) FROM main.{quoted}').fetchone(),db.execute(f'SELECT count(*) FROM original.{quoted}').fetchone())
            schema="SELECT type,name,tbl_name,sql FROM {}.sqlite_master WHERE name NOT IN ('setup_audit_outcome_idx','setup_generation_audit_idx') ORDER BY type,name"
            self.assertEqual(db.execute(schema.format('main')).fetchall(),db.execute(schema.format('original')).fetchall())
            for statement in ('DELETE FROM main.admin_audit WHERE id=1','DELETE FROM main.ledger_events WHERE id=1'):
                with self.assertRaises(sqlite3.IntegrityError):
                    db.execute(statement)
                db.rollback()
        db.close()
        self.assertEqual(self.src.read_bytes(),before)

    def test_each_legacy_index_state(self):
        # A v5 backup may already contain either canonical optional index.
        for prefix in ('008_', '009_'):
            with self.subTest(prefix=prefix):
                with sqlite3.connect(self.src) as db:
                    db.executescript(next((ROOT/'db').glob(prefix+'*.sql')).read_text())
                db.close()
                before=self.src.read_bytes()
                self.assertEqual(self.invoke().returncode,0)
                self.assertEqual(self.src.read_bytes(),before)
                with sqlite3.connect(self.dst) as db:
                    self.assertEqual(db.execute('PRAGMA user_version').fetchone(),(5,))
                    self.assertEqual(db.execute('PRAGMA integrity_check').fetchall(),[('ok',)])
                    self.assertEqual(db.execute("SELECT count(*) FROM sqlite_master WHERE type='index' AND name IN ('setup_audit_outcome_idx','setup_generation_audit_idx')").fetchone(),(2,))
                db.close()
                self.dst.unlink()
                with sqlite3.connect(self.src) as db:
                    db.execute('DROP INDEX '+('setup_audit_outcome_idx' if prefix=='008_' else 'setup_generation_audit_idx'))
                db.close()

    def test_conflicting_named_index_refused_without_publication(self):
        for name in ('setup_audit_outcome_idx','setup_generation_audit_idx'):
            with self.subTest(name=name):
                with sqlite3.connect(self.src) as db:
                    db.execute('CREATE INDEX '+name+' ON admin_audit(actor)')
                db.close()
                before=self.src.read_bytes()
                self.assertNotEqual(self.invoke().returncode,0)
                self.assertFalse(self.dst.exists())
                self.assertEqual(self.src.read_bytes(),before)
                self.assertEqual(list(self.root.iterdir()),[self.src])
                with sqlite3.connect(self.src) as db:
                    db.execute('DROP INDEX '+name)
                db.close()

    def test_already_indexed_refused_without_publication(self):
        with sqlite3.connect(self.src) as db:
            for prefix in ('008_', '009_'):
                db.executescript(next((ROOT/'db').glob(prefix+'*.sql')).read_text())
        db.close()
        before=self.src.read_bytes()
        self.assertNotEqual(self.invoke().returncode,0)
        self.assertFalse(self.dst.exists())
        self.assertEqual(self.src.read_bytes(),before)
        self.assertEqual(list(self.root.iterdir()),[self.src])

    def test_sidecar_and_symlink_refusal(self):
        before=self.src.read_bytes()
        wal=pathlib.Path(str(self.src)+'-wal')
        wal.touch()
        self.assertNotEqual(self.invoke().returncode,0)
        wal.unlink()
        self.dst.symlink_to(self.src)
        self.assertNotEqual(self.invoke().returncode,0)
        self.assertEqual(self.src.read_bytes(),before)

    def test_corrupt_source_not_published(self):
        self.src.write_bytes(b'invalid')
        self.assertNotEqual(self.invoke().returncode,0)
        self.assertFalse(self.dst.exists())
        self.assertEqual(self.src.read_bytes(),b'invalid')
        self.assertEqual(list(self.root.iterdir()),[self.src])
