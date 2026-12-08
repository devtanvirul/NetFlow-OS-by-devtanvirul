"""Host-only schema smoke test. Python is not a router runtime dependency."""
import pathlib
import sqlite3
import unittest

class SchemaTest(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.db.executescript((pathlib.Path(__file__).resolve().parents[1]/"db/001_initial.sql").read_text())
        self.db.execute("INSERT INTO customers(id,name,kind) VALUES(1,'Demo','free')")
    def tearDown(self):
        self.db.close()
    def test_version(self):
        self.assertEqual(self.db.execute("PRAGMA user_version").fetchone()[0],1)
    def test_free_expiry_rejected(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("UPDATE customers SET cycle_end='2027-01-01' WHERE id=1")
    def test_bad_mac(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("INSERT INTO devices VALUES('bad',1,'approved')")
    def test_approval_requires_customer(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("INSERT INTO devices VALUES('02:00:00:00:00:01',NULL,'approved')")
    def test_duplicate_payment(self):
        sql="INSERT INTO payments(customer_id,request_key,amount_minor,method,recorded_at) VALUES(1,'demo',100,'cash',0)"
        self.db.execute(sql)
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute(sql)
    def test_negative_usage(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("INSERT INTO usage_buckets VALUES(1,'day','2026-12-06',-1,0)")
if __name__ == "__main__":
    unittest.main()
