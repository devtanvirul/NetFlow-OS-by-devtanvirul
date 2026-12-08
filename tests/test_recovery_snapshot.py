"""Synthetic off-router recovery candidate tests; no actual restore."""
import pathlib
import sqlite3
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]

class RecoverySnapshot(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        self.src = self.root / "backup.sqlite"
        self.dst = self.root / "candidate.sqlite"
        with sqlite3.connect(self.src) as db:
            for path in sorted((ROOT / "db").glob("00*.sql")):
                db.executescript(path.read_text())
            db.executescript("""
                INSERT INTO customers(id,name,kind,fee_minor,anchor_day,cycle_end,contact)
                  VALUES(1,'Fixture','monthly',120000,15,'2030-01-15','fixture');
                INSERT INTO devices VALUES('02:00:00:00:00:01',1,'approved');
                INSERT INTO payments(id,customer_id,request_key,amount_minor,method,recorded_at)
                  VALUES(1,1,'fixture-payment',120000,'cash',1);
                INSERT INTO ledger_events(customer_id,request_key,payload,kind,recorded_at,charge_minor,receipt_minor,method,balance_before,balance_after,end_before,end_after)
                  VALUES(1,'fixture-ledger','{}','renew',1,120000,120000,'cash',0,0,'2029-12-15','2030-01-15');
                INSERT INTO usage_buckets VALUES(1,'day','2030-01-01',123456,7890);
                INSERT INTO usage_checkpoints VALUES(1,1,1893456000,7890,123456);
                INSERT INTO admin_sessions VALUES(zeroblob(32),'fixture','admin',1893456000,1);
                INSERT INTO admin_credentials(singleton,username,salt,verifier) VALUES(1,'fixture',zeroblob(16),zeroblob(32));
                INSERT INTO admin_audit(actor,action,subject,recorded_at) VALUES('fixture','login','fixture',1);
                UPDATE accounting_settings SET collection_seconds=10,checkpoint_seconds=120;
                UPDATE business_settings SET brand_name='Fixture',accent='#123456',default_fee_minor=120000;
            """)
        db.close()
        self.src.chmod(0o600)

    def invoke(self):
        return subprocess.run([sys.executable, str(ROOT / "scripts/prepare_recovery_snapshot.py"),
                               "--offline-recovery-copy", str(self.src), str(self.dst)],
                              capture_output=True, timeout=20)

    def refused(self):
        before = self.src.read_bytes()
        self.assertNotEqual(self.invoke().returncode, 0)
        self.assertFalse(self.dst.exists())
        self.assertEqual(self.src.read_bytes(), before)

    def test_preserve_data_remove_old_authentication(self):
        before = self.src.read_bytes()
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.src.read_bytes(), before)
        self.assertEqual(self.dst.stat().st_mode & 0o777, 0o600)
        with sqlite3.connect(self.dst) as db:
            db.execute("ATTACH DATABASE ? AS original", (str(self.src),))
            self.assertEqual(db.execute("PRAGMA user_version").fetchone(), (5,))
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchall(), [("ok",)])
            self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])
            tables = db.execute("SELECT name FROM original.sqlite_master WHERE type='table' ORDER BY name").fetchall()
            self.assertEqual(len(tables), 11)
            for (table,) in tables:
                if table in ("admin_sessions", "admin_credentials"):
                    self.assertEqual(db.execute(f"SELECT count(*) FROM main.{table}").fetchone(), (0,))
                    self.assertEqual(db.execute(f"SELECT count(*) FROM original.{table}").fetchone(), (1,))
                else:
                    self.assertEqual(db.execute(f"SELECT * FROM main.{table} ORDER BY 1").fetchall(),
                                     db.execute(f"SELECT * FROM original.{table} ORDER BY 1").fetchall())
            schema = "SELECT type,name,tbl_name,sql FROM {}.sqlite_master ORDER BY type,name"
            self.assertEqual(db.execute(schema.format("main")).fetchall(), db.execute(schema.format("original")).fetchall())
        db.close()
        output = self.dst.read_bytes()
        self.assertNotEqual(self.invoke().returncode, 0)
        self.assertEqual(self.dst.read_bytes(), output)
        self.assertEqual(self.src.read_bytes(), before)

    def test_optional_indexes_may_be_absent(self):
        with sqlite3.connect(self.src) as db:
            db.execute("DROP INDEX setup_audit_outcome_idx")
            db.execute("DROP INDEX setup_generation_audit_idx")
        db.close()
        self.assertEqual(self.invoke().returncode, 0)

    def test_unknown_schema_refused(self):
        with sqlite3.connect(self.src) as db:
            db.execute("CREATE TRIGGER unexpected AFTER DELETE ON admin_sessions BEGIN DELETE FROM customers; END")
        db.close()
        self.refused()

    def test_noncanonical_index_refused(self):
        with sqlite3.connect(self.src) as db:
            db.execute("DROP INDEX setup_audit_outcome_idx")
            db.execute("CREATE INDEX setup_audit_outcome_idx ON admin_audit(actor)")
        db.close()
        self.refused()

    def test_wrong_version_refused(self):
        with sqlite3.connect(self.src) as db:
            db.execute("PRAGMA user_version=4")
        db.close()
        self.refused()

    def test_sidecar_refused(self):
        pathlib.Path(str(self.src) + "-wal").touch()
        self.refused()

    def test_hardlink_refused(self):
        (self.root / "alias.sqlite").hardlink_to(self.src)
        self.refused()

    def test_permissions_refused(self):
        self.src.chmod(0o644)
        self.refused()

    def test_corrupt_snapshot_refused(self):
        self.src.write_bytes(b"not sqlite")
        self.refused()

if __name__ == "__main__":
    unittest.main()
