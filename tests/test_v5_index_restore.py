"""Offline compatibility/restore qualification against the complete v5 schema.

All paths and records are disposable. This is not a production upgrade tool.
"""
import pathlib
import sqlite3
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


class IndexRestore(unittest.TestCase):
    def test_legacy_v5_portal_extension_preserves_rows(self):
        with tempfile.TemporaryDirectory(prefix='nf-v5-portal-') as directory:
            source = pathlib.Path(directory) / 'legacy.db'
            extension = ROOT / 'db/010_portal_settings.sql'
            with sqlite3.connect(source) as db:
                for migration in sorted((ROOT / 'db').glob('*.sql')):
                    if migration != extension:
                        db.executescript(migration.read_text())
                db.execute("INSERT INTO customers(id,name,kind) VALUES(1,'Synthetic free','free')")
                db.commit()
                tables = {n for (n,) in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                self.assertNotIn('portal_settings', tables)
                snapshot = {n: db.execute('SELECT * FROM "' + n + '" ORDER BY 1').fetchall() for n in tables}
                db.executescript(extension.read_text())
                self.assertEqual(db.execute('SELECT * FROM portal_settings').fetchall(), [(1, '', '')])
                db.execute("UPDATE portal_settings SET grace_title='Reminder',grace_message='Pay before cutoff'")
                db.commit()
                db.executescript(extension.read_text())
                self.assertEqual(db.execute('SELECT * FROM portal_settings').fetchall(), [(1, 'Reminder', 'Pay before cutoff')])
                self.assertEqual(db.execute('PRAGMA user_version').fetchone(), (5,))
                self.assertEqual(db.execute('PRAGMA integrity_check').fetchall(), [('ok',)])
                self.assertEqual(db.execute('PRAGMA foreign_key_check').fetchall(), [])
                self.assertEqual({n: db.execute('SELECT * FROM "' + n + '" ORDER BY 1').fetchall() for n in tables}, snapshot)

    def test_full_v5_backup_index_and_restore(self):
        with tempfile.TemporaryDirectory(prefix='nf-v5-index-') as directory:
            root = pathlib.Path(directory)
            source, backup, restored = (root / name for name in ('legacy.db', 'backup.db', 'restored.db'))
            index = ROOT / 'db/009_setup_generation_index.sql'
            with sqlite3.connect(source) as db:
                for f in sorted((ROOT / 'db').glob('*.sql')):
                    if f != index:
                        db.executescript(f.read_text())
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
                    INSERT INTO admin_audit(actor,action,subject,recorded_at) VALUES('fixture','login','fixture',1);
                    UPDATE accounting_settings SET collection_seconds=10,checkpoint_seconds=120;
                    UPDATE business_settings SET brand_name='Synthetic billing',accent='#123456',default_fee_minor=120000;
                    UPDATE portal_settings SET grace_title='Synthetic grace',grace_message='Pay before cutoff';
                """)
                db.commit()

                def snapshot(conn):
                    tables = conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").fetchall()
                    return {name: conn.execute('SELECT * FROM "' + name.replace('"', '""') + '" ORDER BY 1').fetchall()
                            for (name,) in tables}

                def check(conn):
                    self.assertEqual(conn.execute('PRAGMA user_version').fetchone(), (5,))
                    self.assertEqual(conn.execute('PRAGMA integrity_check').fetchall(), [('ok',)])
                    self.assertEqual(conn.execute('PRAGMA foreign_key_check').fetchall(), [])

                def schema(conn):
                    return conn.execute("SELECT type,name,tbl_name,sql FROM sqlite_master WHERE name!='setup_generation_audit_idx' ORDER BY type,name").fetchall()

                check(db)
                rows, old_schema = snapshot(db), schema(db)
                self.assertEqual(set(rows), {'customers', 'devices', 'payments', 'usage_buckets', 'ledger_events', 'admin_sessions', 'admin_audit', 'admin_credentials', 'usage_checkpoints', 'accounting_settings', 'business_settings', 'portal_settings'})
                self.assertEqual(rows['portal_settings'], [(1, 'Synthetic grace', 'Pay before cutoff')])
                with sqlite3.connect(backup) as copy:
                    db.backup(copy)
                    check(copy)
                    self.assertEqual(snapshot(copy), rows)
                    self.assertEqual(schema(copy), old_schema)
                backup_bytes = backup.read_bytes()
                db.executescript(index.read_text())
                db.executescript(index.read_text())
                check(db)
                self.assertEqual(snapshot(db), rows)
                self.assertEqual(schema(db), old_schema)
                self.assertEqual(db.execute("SELECT count(*) FROM sqlite_master WHERE name='setup_generation_audit_idx'").fetchone(), (1,))
                for statement in ('DELETE FROM admin_audit', 'DELETE FROM ledger_events'):
                    with self.assertRaises(sqlite3.IntegrityError):
                        db.execute(statement)
                    db.rollback()
                self.assertEqual(snapshot(db), rows)
                self.assertEqual(backup.read_bytes(), backup_bytes)
            with sqlite3.connect(backup) as copy, sqlite3.connect(restored) as recovered:
                copy.backup(recovered)
                check(recovered)
                self.assertEqual(snapshot(recovered), rows)
                self.assertEqual(schema(recovered), old_schema)
                self.assertEqual(recovered.execute("SELECT count(*) FROM sqlite_master WHERE name='setup_generation_audit_idx'").fetchone(), (0,))


if __name__ == '__main__':
    unittest.main()
