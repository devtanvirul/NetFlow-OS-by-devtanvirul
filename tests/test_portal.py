"""Isolated CGI tests with synthetic trusted neighbor observations."""
import json
import datetime
import pathlib
import sqlite3
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]

class Portal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.exe = pathlib.Path(cls.tmp.name) / 'portal'
        subprocess.run(['cc','-std=c99','-Os','-Wall','-Wextra','-Werror','-pedantic','-DNF_HOST_TEST','-DNF_PORTAL_ADDR="192.0.2.1"','-Isrc','src/billing.c','src/network.c','src/portal_api.c','tests/neighbor_fixture.c','-lsqlite3','-o',str(cls.exe)],cwd=ROOT,check=True)
    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()
    def setUp(self):
        self.tmpdb = tempfile.TemporaryDirectory()
        self.path = pathlib.Path(self.tmpdb.name) / 'portal.sqlite'
        self.db = sqlite3.connect(self.path)
        for p in sorted((ROOT/'db').glob('*.sql')):
            self.db.executescript(p.read_text())
    def tearDown(self):
        self.db.close(); self.tmpdb.cleanup()
    def call(self,request=False,**overrides):
        env=dict(REQUEST_METHOD='POST' if request else 'GET',PATH_INFO='/request' if request else '/status',REMOTE_ADDR='192.0.2.2',SERVER_ADDR='192.0.2.1',NF_TEST_DB=str(self.path),HTTP_ORIGIN='http://192.0.2.1:8080',CONTENT_TYPE='application/json',CONTENT_LENGTH='0')
        env.update(overrides)
        p=subprocess.run([str(self.exe)],env=env,input=b'',capture_output=True,check=True,timeout=5)
        head,body=p.stdout.split(b'\r\n\r\n',1)
        self.assertIn(b'Cache-Control: no-store',head)
        self.assertNotIn(b'Access-Control-Allow-Origin',head)
        return int(head.split()[1]),json.loads(body)
    def count(self):
        return self.db.execute('SELECT count(*) FROM devices').fetchone()[0]
    def test_subscriber_listener_scope(self):
        for local,peer in [('192.168.1.1','192.0.2.2'),('192.0.2.1','192.168.1.2'),('192.0.2.1','192.0.2.255'),('192.0.2.1','192.0.2.0'),('192.0.2.1','192.0.2.1'),('','192.0.2.2')]:
            self.assertEqual(self.call(True,SERVER_ADDR=local,REMOTE_ADDR=peer,HTTP_X_FORWARDED_FOR='192.0.2.2')[0],403)
        self.assertEqual(self.count(),0)
    def test_status_does_not_register(self):
        self.assertEqual(self.call(),(200,{'state':'unknown','mac':'04:00:00:00:00:aa'}));self.assertEqual(self.count(),0)
    def test_random_mac_no_registration(self):
        for request in (False,True):
            self.assertEqual(self.call(request,REMOTE_ADDR='192.0.2.4'),(200,{'state':'random_mac'}))
        self.assertEqual(self.count(),0)
        self.db.execute("INSERT INTO customers(id,name,kind) VALUES(1,'existing','free')")
        self.db.execute("INSERT INTO devices VALUES('02:00:00:00:00:aa',1,'approved')")
        self.db.commit()
        self.assertEqual(self.call(True,REMOTE_ADDR='192.0.2.4'),(200,{'state':'free'}))
    def test_request_idempotent(self):
        for _ in range(2):self.assertEqual(self.call(True),(200,{'state':'pending'}))
        self.assertEqual(self.count(),1)
    def test_forwarded_identity_ignored(self):
        self.assertEqual(self.call(True,REMOTE_ADDR='192.0.2.3',HTTP_X_FORWARDED_FOR='192.0.2.2',HTTP_X_MAC='02:00:00:00:00:aa'),(200,{'state':'unknown'}));self.assertEqual(self.count(),0)
    def test_no_mac_or_body(self):
        self.assertEqual(self.call(True,QUERY_STRING='mac=02:00:00:00:00:aa')[0],400)
        self.assertEqual(self.call(True,CONTENT_LENGTH='12')[0],400);self.assertEqual(self.count(),0)
    def test_no_cross_origin_form(self):
        self.assertEqual(self.call(True,HTTP_ORIGIN='')[0],403);self.assertEqual(self.count(),0)
        self.assertEqual(self.call(True,HTTP_ORIGIN='http://evil.invalid')[0],403)
        self.assertEqual(self.call(True,CONTENT_TYPE='text/plain')[0],403)
        self.assertEqual(self.call(True,HTTP_ORIGIN='null')[0],403)
    def test_approved_status_no_pii(self):
        self.call(True);self.db.execute("INSERT INTO customers(id,name,kind,contact) VALUES(1,'demo','free','private')");self.db.execute("UPDATE devices SET customer_id=1,state='approved'");self.db.commit()
        self.assertEqual(self.call(),(200,{'state':'free'}))
        self.db.execute('UPDATE customers SET archived=1');self.db.commit();self.assertEqual(self.call(True),(200,{'state':'blocked'}))
    def test_grace_cutoff_only_for_approved_monthly_peer(self):
        today=datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=6))).date()
        self.call(True)
        self.db.execute("INSERT INTO customers(id,name,kind,anchor_day,cycle_end,extra_days) VALUES(1,'demo','monthly',?,?,2)",(today.day,today.isoformat()))
        self.db.execute("UPDATE devices SET customer_id=1,state='approved'");self.db.commit()
        self.assertEqual(self.call(),(200,{'state':'active','grace_until':(today+datetime.timedelta(days=2)).isoformat()}))
        self.db.execute("UPDATE portal_settings SET grace_title=?,grace_message=?",('বিল','"quoted" \\ <text>'))
        self.db.commit()
        self.assertEqual(self.call(),(200,{'state':'active','grace_until':(today+datetime.timedelta(days=2)).isoformat(),'grace_title':'বিল','grace_message':'"quoted" \\ <text>'}))
        self.assertEqual(self.call(REMOTE_ADDR='192.0.2.3'),(200,{'state':'unknown'}))
        self.db.execute('DROP TABLE portal_settings');self.db.commit()
        self.assertEqual(self.call(),(200,{'state':'active','grace_until':(today+datetime.timedelta(days=2)).isoformat()}))
        self.db.execute('UPDATE customers SET blocked=1');self.db.commit()
        self.assertEqual(self.call(),(200,{'state':'blocked'}))
    def test_admin_route_not_available(self):
        self.assertEqual(self.call(True,PATH_INFO='/customers')[0],404)
    def test_bad_schema(self):
        self.db.execute('PRAGMA user_version=3');self.db.commit();self.assertEqual(self.call(True)[0],503)

if __name__=='__main__':unittest.main()
