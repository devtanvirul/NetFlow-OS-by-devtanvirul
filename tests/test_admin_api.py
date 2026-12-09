"""Off-router CGI contract tests; never run against a real customer DB."""
import hashlib
import json
import os
import pathlib
import secrets
import sqlite3
import subprocess
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]

class AdminAPI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.exe = pathlib.Path(cls.tmp.name) / 'nf-api'
        flags = subprocess.check_output(['pkg-config', '--cflags', '--libs', 'sqlite3', 'json-c', 'openssl'], text=True).split()
        subprocess.run(['cc', '-std=c99', '-Os', '-Wall', '-Wextra', '-Werror', '-pedantic', '-DNF_HOST_TEST', '-Isrc', 'src/admin_api.c', 'src/billing.c', 'src/auth.c', 'src/ledger.c', 'src/netconfig.c', 'src/personal_inventory.c', *flags, '-o', str(cls.exe)], cwd=ROOT, check=True)
    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.path = pathlib.Path(self.directory.name) / 'test.sqlite'
        self.db = sqlite3.connect(self.path)
        for migration in sorted((ROOT / 'db').glob('*.sql')):
            self.db.executescript(migration.read_text())
        self.admin, self.viewer, self.expired, self.revoked = [secrets.token_hex(32) for _ in range(4)]
        now = int(time.time())
        for token, role, expires, revoked in [(self.admin,'admin',now+600,0),(self.viewer,'viewer',now+600,0),(self.expired,'admin',now-1,0),(self.revoked,'admin',now+600,1)]:
            self.db.execute('INSERT INTO admin_sessions VALUES(?,?,?,?,?)',(hashlib.sha256(token.encode()).digest(),role,role,expires,revoked))
        self.db.commit()
    def tearDown(self):
        self.db.close()
        self.directory.cleanup()
    def call(self,path='/customers',method='GET',token=None,data=None,raw=None,**overrides):
        raw = raw if raw is not None else json.dumps(data).encode() if data is not None else b''
        env = {'PATH_INFO':path,'REQUEST_METHOD':method,'HTTPS':'on','SERVER_ADDR':'192.168.1.1','REMOTE_ADDR':'192.168.1.20','NF_TEST_DB':str(self.path),'NF_TEST_CACHE':self.directory.name,'CONTENT_TYPE':'application/json','CONTENT_LENGTH':str(len(raw)),'HTTP_AUTHORIZATION':'Bearer '+(self.admin if token is None else token)}
        env.update(overrides)
        proc = subprocess.run([str(self.exe)],input=raw,env=env,capture_output=True,check=True,timeout=5)
        headers, response = proc.stdout.split(b'\r\n\r\n',1)
        self.assertIn(b'Cache-Control: no-store',headers)
        return int(headers.split()[1]),json.loads(response)
    def customer(self,**changes):
        data = dict(name='Demo',contact='',kind='free',fee_minor=0,anchor_day=0,cycle_end='',down_kbps=0,up_kbps=0)
        data.update(changes)
        return data
    def create(self,**changes):
        status,result = self.call(method='POST',data=self.customer(**changes))
        self.assertEqual(status,201)
        return result['id']
    def test_session_expiry_while_reading_request_body(self):
        expiry = int(time.time()) + 2
        self.db.execute("UPDATE admin_sessions SET expires_at=? WHERE actor=\'admin\'", (expiry,))
        self.db.commit()
        raw = json.dumps(self.customer()).encode()
        env = dict(PATH_INFO="/customers", REQUEST_METHOD="POST", HTTPS="on", SERVER_ADDR="192.168.1.1", REMOTE_ADDR="192.168.1.20", NF_TEST_DB=str(self.path), NF_TEST_CACHE=self.directory.name, CONTENT_TYPE="application/json", CONTENT_LENGTH=str(len(raw)), HTTP_AUTHORIZATION="Bearer "+self.admin)
        before = self.path.read_bytes()
        with subprocess.Popen([str(self.exe)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env) as proc:
            # Keep the CGI blocked on its request body until the real session expires.
            # The old timestamp, sampled before fread, incorrectly authorized this.
            time.sleep(max(0, expiry-time.time())+0.15)
            self.assertIsNone(proc.poll())
            stdout, stderr = proc.communicate(raw, timeout=5)
            self.assertEqual(proc.returncode, 0, stderr)
        self.assertEqual(int(stdout.split()[1]), 401)
        self.assertEqual(self.path.read_bytes(), before)
    def test_lab_transaction_routes_not_in_candidate(self):
        origin={'HTTP_ORIGIN':'https://192.168.1.1'}
        self.assertEqual(self.call('/setup/lab-apply','POST',data={},**origin)[0],404)
        self.assertEqual(self.call('/setup/lab-confirm','POST',data={'transaction_id':'a'*64},**origin)[0],404)
    def test_transaction_terminal_readback(self):
        tid='a'*64
        path='/setup/transactions/'+tid
        now=int(time.time())
        def record(actor,action,subject=tid):
            self.db.execute('INSERT INTO admin_audit(actor,action,subject,recorded_at) VALUES(?,?,?,?)',(actor,action,subject,now))
            self.db.commit()
        self.assertEqual(self.call(path)[0],404)
        self.assertEqual(self.call(path,token='')[0],401)
        self.assertEqual(self.call(path,token=self.revoked)[0],401)
        self.assertEqual(self.call(path,token=self.expired)[0],401)
        self.assertEqual(self.call(path,token=self.viewer)[0],403)
        self.assertEqual(self.call(path,'POST',data={})[0],405)
        for invalid in ('','A'*64,'a'*63,'a'*65,'a'*63+'/','g'*64):
            self.assertEqual(self.call('/setup/transactions/'+invalid)[0],400)
        record('admin','setup_apply_intent')
        record('admin','setup_apply_accepted')
        record('admin','setup_confirm_rejected')
        before=self.path.read_bytes()
        self.assertEqual(self.call(path),(200,dict(transaction_id=tid,outcome='unresolved')))
        self.assertEqual(self.path.read_bytes(),before)
        other=secrets.token_hex(32)
        same_actor=secrets.token_hex(32)
        for token,actor in ((other,'other'),(same_actor,'admin')):
            self.db.execute('INSERT INTO admin_sessions VALUES(?,?,?,?,?)',(hashlib.sha256(token.encode()).digest(),actor,'admin',now+600,0))
        self.db.commit()
        self.assertEqual(self.call(path,token=other)[0],404)
        record('admin','setup_tx_confirmed')
        self.assertEqual(self.call(path,token=same_actor),(200,dict(transaction_id=tid,outcome='confirmed')))
        rid='b'*64
        record('admin','setup_apply_intent',rid)
        record('admin','setup_tx_rolledback',rid)
        self.assertEqual(self.call('/setup/transactions/'+rid),(200,dict(transaction_id=rid,outcome='rolled_back')))
        record('admin','setup_tx_rolledback')
        self.assertEqual(self.call(path)[0],500)
        duplicate='c'*64
        record('admin','setup_apply_intent',duplicate)
        record('admin','setup_tx_confirmed',duplicate)
        record('admin','setup_tx_confirmed',duplicate)
        self.assertEqual(self.call('/setup/transactions/'+duplicate)[0],500)
        wrong_actor='d'*64
        record('admin','setup_apply_intent',wrong_actor)
        record('other','setup_tx_confirmed',wrong_actor)
        self.assertEqual(self.call('/setup/transactions/'+wrong_actor)[0],500)
        self.assertEqual(self.call('/setup/transactions/'+wrong_actor,token=other)[0],404)
    def test_transaction_audit_budget_and_legacy(self):
        tid='e'*64
        path='/setup/transactions/'+tid
        now=int(time.time())
        self.db.execute("INSERT INTO admin_audit(actor,action,subject,recorded_at) VALUES('admin','setup_apply_intent',?,?)",(tid,now))
        # Older v5 without optional index remains compatible at small scale.
        self.db.execute('DROP INDEX setup_audit_outcome_idx')
        self.db.commit()
        self.assertEqual(self.call(path)[1]['outcome'],'unresolved')
        # An unindexed large history must abort, not return a partial result.
        self.db.execute("WITH RECURSIVE seq(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM seq WHERE x<400000) INSERT INTO admin_audit(actor,action,subject,recorded_at) SELECT 'admin','login','admin',? FROM seq",(now,))
        self.db.commit()
        self.assertEqual(self.call(path)[0],500)
        self.db.executescript((ROOT/'db'/'008_setup_audit_index.sql').read_text())
        before=self.path.read_bytes()
        self.assertEqual(self.call(path),(200,dict(transaction_id=tid,outcome='unresolved')))
        self.assertEqual(self.path.read_bytes(),before)
    def test_portal_settings(self):
        path='/settings/portal'
        origin={'HTTP_ORIGIN':'https://192.168.1.1'}
        default=dict(grace_title='',grace_message='')
        data=dict(grace_title='বিল পরিশোধ',grace_message='Please pay "now" <text>')
        self.assertEqual(self.call(path),(200,default))
        self.assertEqual(self.call(path,token=self.viewer)[0],403)
        self.assertEqual(self.call(path,'POST',data=data)[0],403)
        self.assertEqual(self.call(path,'POST',data=data,token=self.viewer,**origin)[0],403)
        for bad in [dict(grace_title=''),dict(grace_title=' '*2),dict(grace_message='x'*1201),dict(grace_message='a\nb')]:
            self.assertEqual(self.call(path,'POST',data={**data,**bad},**origin)[0],400)
        self.assertEqual(self.call(path,'POST',data=data,**origin),(200,data))
        self.assertEqual(self.call(path),(200,data))
        self.assertEqual(self.db.execute("SELECT subject FROM admin_audit WHERE action=?",(path,)).fetchone(),('portal_settings',))
        self.db.execute("CREATE TRIGGER fail_portal_audit BEFORE INSERT ON admin_audit BEGIN SELECT RAISE(ABORT,'fixture'); END")
        self.db.commit()
        self.assertEqual(self.call(path,'POST',data=default,**origin)[0],500)
        self.assertEqual(self.call(path),(200,data))
        self.db.execute('DROP TRIGGER fail_portal_audit');self.db.commit()
        self.assertEqual(self.call(path,'POST',data=default,**origin),(200,default))
        self.db.execute('DROP TABLE portal_settings');self.db.commit()
        self.assertEqual(self.call(path)[0],500)
        self.assertEqual(self.call('/customers')[0],200)
    def test_business_settings(self):
        path='/settings/business'
        origin={'HTTP_ORIGIN':'https://192.168.1.1'}
        data=dict(brand_name='Fixture Network',accent='#123abc',bkash_number='01000000000',default_fee_minor=50000)
        self.assertEqual(self.call(path)[1]['brand_name'],'NetFlow OS')
        self.assertEqual(self.call(path,token=self.viewer)[0],403)
        self.assertEqual(self.call(path,'POST',data=data)[0],403)
        self.assertEqual(self.call(path,'POST',data=data,token=self.viewer,**origin)[0],403)
        for change in [dict(accent='#GGGGGG'),dict(bkash_number='123'),dict(brand_name=' '),dict(default_fee_minor=-1)]:
            self.assertEqual(self.call(path,'POST',data={**data,**change},**origin)[0],400)
        self.assertEqual(self.call(path,'POST',data=data,**origin),(200,data))
        self.assertEqual(self.call(path),(200,data))
        self.assertEqual(self.db.execute('SELECT brand_name,default_fee_minor FROM business_settings').fetchone(),('Fixture Network',50000))
        self.assertEqual(self.db.execute("SELECT subject FROM admin_audit WHERE action=?",(path,)).fetchone(),('business_settings',))
        self.db.execute("CREATE TRIGGER fail_business_audit BEFORE INSERT ON admin_audit BEGIN SELECT RAISE(ABORT,'fixture'); END")
        self.db.commit()
        self.assertEqual(self.call(path,'POST',data={**data,'brand_name':'Not saved'},**origin)[0],500)
        self.assertEqual(self.call(path)[1],data)
        self.db.execute('DROP TABLE business_settings');self.db.commit()
        self.assertEqual(self.call(path)[0],500)
        self.assertEqual(self.call('/customers')[0],200)
    def test_setup_capability_contract(self):
        path='/setup/capabilities'
        before=self.path.read_bytes()
        self.assertEqual(self.call(path),(200,dict(validation_available=True,activation_available=False,rollback_scope='firewall_only',native_qualification='pending')))
        for token,code in (('',401),(self.expired,401),(self.revoked,401),(self.viewer,403)):
            self.assertEqual(self.call(path,token=token)[0],code)
        self.assertEqual(self.call(path,'POST',data={})[0],405)
        self.assertEqual(self.call(path,HTTPS='off')[0],403)
        self.assertEqual(self.call(path,SERVER_ADDR='10.77.30.1')[0],403)
        self.assertEqual(self.path.read_bytes(),before)
    def test_offline_setup_preview(self):
        path='/setup/validate'
        data=dict(uplink='dhcp',personal_ssid='Fixture LAN',personal_key='fixture-secret-123',
                  portal_ssid='Fixture Portal',guest=0,guest_ssid='',guest_key='',
                  isp_user='',isp_password='',wisp_ssid='',wisp_key='',wisp_radio=0,channel24=0,channel5=0)
        origin={'HTTP_ORIGIN':'https://192.168.1.1'}
        before=self.path.read_bytes()
        self.assertEqual(self.call(path,'POST',data=data,token='',**origin)[0],401)
        self.assertEqual(self.call(path,'POST',data=data,token=self.viewer,**origin)[0],403)
        self.assertEqual(self.call(path,'POST',data=data)[0],403)
        self.assertEqual(self.call(path,'POST',data=data,HTTP_ORIGIN='https://evil.invalid')[0],403)
        self.assertEqual(self.call(path,'POST',data=data,**origin),(200,dict(validated=True,applied=False,saved=False)))
        for changes in [dict(personal_key='short'),dict(personal_ssid="bad'quote"),
                        dict(portal_ssid=data['personal_ssid']),dict(channel5=37),
                        dict(uplink='pppoe'),dict(guest=1),dict(isp_password='unexpected'),
                        dict(uplink='wisp'),dict(uplink='wisp',wisp_ssid=data['personal_ssid'],wisp_key='fixture-wisp-key'),
                        dict(uplink='wisp',wisp_ssid=data['portal_ssid'],wisp_key='fixture-wisp-key'),
                        dict(uplink='wisp',wisp_ssid='Fixture guest',wisp_key='fixture-wisp-key',guest=1,guest_ssid='Fixture guest',guest_key='fixture-guest-key')]:
            self.assertEqual(self.call(path,'POST',data={**data,**changes},**origin)[0],400)
        self.assertEqual(self.call(path,'POST',data={**data,'uplink':'pppoe','isp_user':'fixture','isp_password':'fixture-isp'},**origin)[0],200)
        self.assertEqual(self.call(path,'POST',data={**data,'uplink':'wisp','wisp_ssid':'Fixture uplink','wisp_key':'fixture-wisp-key'},**origin)[0],200)
        self.assertEqual(self.call(path,'POST',data={**data,'guest':1,'guest_ssid':'Fixture guest','guest_key':'fixture-guest-key'},**origin)[0],200)
        self.assertEqual(self.path.read_bytes(),before)
    def test_management_listener_scope(self):
        for local,peer in [('10.77.30.1','192.168.1.20'),('192.168.1.1','10.77.30.2'),('192.168.1.1','192.168.1.255'),('192.168.1.1','192.168.1.0'),('192.168.1.1','192.168.1.1'),('192.168.1.1','::ffff:192.168.1.20'),('','192.168.1.20')]:
            self.assertEqual(self.call(SERVER_ADDR=local,REMOTE_ADDR=peer,HTTP_X_FORWARDED_FOR='192.168.1.20')[0],403)
        self.assertEqual(self.call()[0],200)
    def test_cached_traffic_snapshot(self):
        path='/traffic/snapshot'
        self.assertEqual(self.call(path)[1]['state'],'unavailable')
        self.assertEqual(self.call(path,token='')[0],401)
        file=pathlib.Path(self.directory.name)/'traffic'
        ms=int(time.monotonic()*1000)
        file.write_text(f'NF1 1 {int(time.time())} {ms} 2 9007199254740993 20\n')
        file.chmod(0o600)
        data=self.call(path,token=self.viewer)[1]
        self.assertEqual((data['state'],data['generation_up_bytes'],data['customer_count']),('fresh','9007199254740993',2))
        file.write_text(f'NF1 1 {int(time.time())} {max(0,ms-120000)} 2 1 2\n')
        if ms>=120000:self.assertEqual(self.call(path)[1]['state'],'stale')
        file.chmod(0o644)
        self.assertEqual(self.call(path)[1]['state'],'unavailable')
        file.chmod(0o600)
        for bad in ('NF1 1 1796493600 0 2 9999999999999999999 20\n','NF1 1 1796493600 0 2 1 2\nextra','NF1 1 1796493600 0 2 1 2','NF1 1 1796493600 0 2 -1 2\n'):
            file.write_text(bad)
            self.assertEqual(self.call(path)[1]['state'],'unavailable')
        file.unlink()
        file.symlink_to(self.path)
        self.assertEqual(self.call(path)[1]['state'],'unavailable')
    def test_accounting_settings(self):
        path='/settings/accounting'
        self.assertEqual(self.call(path)[1]['collection_seconds'],15)
        self.assertEqual(self.call(path)[1]['checkpoint_seconds'],60)
        for c,k in [(0,60),(7,60),(60,30),(15,31),(15,600)]:
            self.assertEqual(self.call(path,'POST',data=dict(collection_seconds=c,checkpoint_seconds=k))[0],400)
        data=dict(collection_seconds=60,checkpoint_seconds=120)
        self.assertEqual(self.call(path,'POST',token=self.viewer,data=data)[0],403)
        self.assertEqual(self.call(path,'POST',token='',data=data)[0],401)
        self.assertEqual(self.call(path,'POST',data=data)[0],200)
        self.assertEqual(self.call(path,'POST',data=data)[0],200)
        self.assertEqual(self.call(path)[1]['collection_seconds'],60)
        self.assertEqual(self.db.execute('SELECT collection_seconds,checkpoint_seconds FROM accounting_settings').fetchone(),(60,120))
        self.assertEqual(self.db.execute("SELECT count(*) FROM admin_audit WHERE action=?",(path,)).fetchone()[0],1)
    def test_accounting_legacy_v5(self):
        self.db.execute('DROP TABLE accounting_settings');self.db.commit()
        self.assertEqual(self.call('/settings/accounting')[1]['collection_seconds'],15)
        self.assertEqual(self.call('/settings/accounting','POST',data=dict(collection_seconds=30,checkpoint_seconds=60))[0],500)
    def test_missing_and_fake_token(self):
        for token in ['',secrets.token_hex(32),'bad']:
            self.assertEqual(self.call(token=token)[0],401)
    def test_expired_and_revoked(self):
        for token in [self.expired,self.revoked]:
            self.assertEqual(self.call(token=token)[0],401)
    def test_https_required(self):
        self.assertEqual(self.call(HTTPS='off',HTTP_X_FORWARDED_PROTO='https')[0],403)
    def test_cookie_not_auth(self):
        self.assertEqual(self.call(token='',HTTP_COOKIE='session='+self.admin)[0],401)
    def test_viewer_read_only(self):
        self.assertEqual(self.call(token=self.viewer)[0],200)
        self.assertEqual(self.call(method='POST',token=self.viewer,data=self.customer())[0],403)
    def test_free_create_list(self):
        i=self.create(name='ডেমো')
        status,res=self.call()
        self.assertEqual((status,res['items'][0]['id'],res['items'][0]['name']), (200,i,'ডেমো'))
        self.assertIsNone(res['items'][0]['cycle_end'])
    def test_monthly_valid_and_invalid_date(self):
        self.create(kind='monthly',fee_minor=30000,anchor_day=31,cycle_end='2027-02-28')
        for day in ['2027-02-29','2027-02-27','bad']:
            self.assertEqual(self.call(method='POST',data=self.customer(kind='monthly',fee_minor=30000,anchor_day=31,cycle_end=day))[0],400)
    def test_bad_payload(self):
        for data in [self.customer(name=' '), self.customer(name='a\x00b'), self.customer(fee_minor=1),self.customer(down_kbps=-1),self.customer(up_kbps=1.5),self.customer(unexpected=True)]:
            self.assertEqual(self.call(method='POST',data=data)[0],400)
    def test_body_limit_and_method(self):
        self.assertEqual(self.call(method='POST',raw=b'x'*8193)[0],413)
        self.assertEqual(self.call(method='POST',raw=b'{"a":1} junk')[0],400)
        self.assertEqual(self.call(method='POST',raw=b'{}',CONTENT_LENGTH='3')[0],400)
        self.assertEqual(self.call(method='POST',raw=b'{}',CONTENT_TYPE='text/plain')[0],400)
        self.assertEqual(self.call(method='DELETE')[0],405)
    def test_update_archive_and_audit(self):
        i=self.create()
        data=dict(id=i,name='Edited',contact='demo',down_kbps=1000,up_kbps=2000,blocked=0,fee_minor=0)
        self.assertEqual(self.call('/customers/update','POST',data=data)[0],200)
        self.assertEqual(self.call('/customers/archive','POST',data={'id':i})[0],200)
        self.assertEqual(self.call('/customers/update','POST',data=data)[0],409)
        self.assertEqual(self.db.execute('SELECT archived,blocked,down_kbps FROM customers').fetchone(),(1,1,1000))
        self.assertEqual(self.db.execute('SELECT count(*) FROM admin_audit').fetchone()[0],3)
    def test_approval_and_duplicate(self):
        a,b=self.create(),self.create()
        self.db.execute("INSERT INTO devices VALUES('02:00:00:00:00:aa',NULL,'pending')");self.db.commit()
        data={'customer_id':a,'mac':'02:00:00:00:00:AA'}
        self.assertEqual(self.call('/devices/approve','POST',data=data)[0],200)
        self.assertEqual(self.call('/devices/approve','POST',data={**data,'customer_id':b})[0],409)
        self.assertEqual(self.call('/devices')[1]['items'][0]['customer_id'],a)
        self.assertEqual(self.call('/devices/block','POST',data={'mac':data['mac']})[0],200)
        self.assertEqual(self.call('/devices/approve','POST',data=data)[0],409)
    def test_invalid_mac_and_blocked_customer(self):
        i=self.create()
        for mac in ['ff:ff:ff:ff:ff:ff','00:00:00:00:00:00','01:00:00:00:00:00','bad']:
            self.assertEqual(self.call('/devices/approve','POST',data={'customer_id':i,'mac':mac})[0],400)
        self.call('/customers/archive','POST',data={'id':i})
        self.assertEqual(self.call('/devices/approve','POST',data={'customer_id':i,'mac':'02:00:00:00:00:01'})[0],409)
    def test_audit_atomic_rollback(self):
        self.db.execute("CREATE TRIGGER fail_audit BEFORE INSERT ON admin_audit BEGIN SELECT RAISE(ABORT,'test'); END;");self.db.commit()
        self.assertEqual(self.call(method='POST',data=self.customer())[0],500)
        self.assertEqual(self.db.execute('SELECT count(*) FROM customers').fetchone()[0],0)
    def test_sql_injection_is_data(self):
        name="x'); DROP TABLE customers; --"
        self.create(name=name)
        self.assertEqual(self.call()[1]['items'][0]['name'],name)
    def test_read_limit_and_no_token_leak(self):
        self.db.executemany("INSERT INTO customers(name,kind) VALUES(?,'free')",[(str(i),) for i in range(101)]);self.db.commit()
        status,res=self.call()
        self.assertEqual(status,200)
        self.assertEqual(len(res['items']),100)
        self.assertTrue(res['truncated'])
        self.assertNotIn(self.admin,json.dumps(res))
    def test_wrong_schema(self):
        self.db.execute('PRAGMA user_version=2');self.db.commit()
        self.assertEqual(self.call()[0],500)

    def provision(self):
        password = secrets.token_hex(20)
        salt=secrets.token_bytes(16)
        self.db.execute('INSERT INTO admin_credentials(singleton,username,salt,verifier) VALUES(1,?,?,?)',('owner',salt,hashlib.pbkdf2_hmac('sha256',password.encode(),salt,600000)))
        self.db.commit()
        return password
    def login(self,password):
        return self.call('/login','POST',token='',data={'username':'owner','password':password})
    def test_login_logout(self):
        pw=self.provision()
        status,result=self.login(pw)
        self.assertEqual(status,200)
        token=result['token']; self.assertEqual(len(token),64)
        self.assertEqual(self.call(token=token)[0],200)
        self.assertEqual(self.call('/logout','POST',token=token,data={})[0],200)
        self.assertEqual(self.call(token=token)[0],401)
        self.assertIsNotNone(self.db.execute('SELECT digest FROM admin_sessions WHERE digest=?',(hashlib.sha256(token.encode()).digest(),)).fetchone())
    def test_logout_all(self):
        pw=self.provision(); a=self.login(pw)[1]['token']; b=self.login(pw)[1]['token']
        self.assertEqual(self.call('/logout-all','POST',token=a,data={})[0],200)
        self.assertEqual(self.call(token=b)[0],401)
    def test_login_rate_limit(self):
        pw=self.provision()
        for _ in range(5): self.assertEqual(self.login('wrong-password-long')[0],401)
        self.assertEqual(self.login(pw)[0],429)
        self.db.execute('UPDATE admin_credentials SET retry_at=?',(int(time.time())-1,)); self.db.commit()
        self.assertEqual(self.login(pw)[0],200)
    def test_request_atomic(self):
        self.db.execute("INSERT INTO devices VALUES('02:00:00:00:00:bb',NULL,'pending')");self.db.commit()
        data=self.customer(mac='02:00:00:00:00:bb')
        self.assertEqual(self.call('/requests/approve','POST',data=data)[0],201)
        self.assertEqual(self.call('/requests/approve','POST',data=data)[0],409)
        self.assertEqual(self.db.execute('SELECT count(*) FROM customers').fetchone()[0],1)
        self.assertEqual(self.db.execute('SELECT state FROM devices').fetchone()[0],'approved')
    def payment(self,i,**changes):
        data=dict(customer_id=i,amount_minor=30000,months=1,undo_id=0,policy=0,key='pay1',method='cash',reference='')
        data.update(changes);return data
    def test_payment_auth_replay_undo(self):
        i=self.create(kind='monthly',fee_minor=30000,anchor_day=31,cycle_end='2099-01-31'); data=self.payment(i)
        self.assertEqual(self.call('/payments/apply','POST',token=self.viewer,data=data)[0],403)
        status,result=self.call('/payments/apply','POST',data=data)
        self.assertEqual((status,result['cycle_end'],result['balance_minor']),(200,'2099-02-28',0))
        self.assertTrue(self.call('/payments/apply','POST',data=data)[1]['replayed'])
        undo=self.payment(i,key='undo1',months=0,amount_minor=0,method='',undo_id=result['id'])
        self.assertEqual(self.call('/payments/apply','POST',data=undo)[1]['cycle_end'],'2099-01-31')
        self.assertEqual(self.db.execute('SELECT count(*) FROM ledger_events').fetchone()[0],2)
        self.assertEqual(self.db.execute("SELECT count(*) FROM admin_audit WHERE action='/payments/apply'").fetchone()[0],2)
    def test_payment_audit_rollback(self):
        i=self.create(kind='monthly',fee_minor=30000,anchor_day=31,cycle_end='2099-01-31')
        self.db.execute("CREATE TRIGGER fail_payment_audit BEFORE INSERT ON admin_audit BEGIN SELECT RAISE(ABORT,'test'); END;");self.db.commit()
        self.assertEqual(self.call('/payments/apply','POST',data=self.payment(i))[0],500)
        self.assertEqual(self.db.execute('SELECT count(*) FROM ledger_events').fetchone()[0],0)
        self.assertEqual(self.db.execute('SELECT cycle_end FROM customers').fetchone()[0],'2099-01-31')
    def test_archived_and_overdue_payment(self):
        i=self.create(kind='monthly',fee_minor=30000,anchor_day=31,cycle_end='2020-01-31')
        status,result=self.call('/payments/apply','POST',data=self.payment(i))
        self.assertEqual((status,result['error']),(409,'overdue_policy_required'))
        self.call('/customers/archive','POST',data={'id':i})
        self.assertEqual(self.call('/payments/apply','POST',data=self.payment(i,policy=2))[0],409)
    def test_grace_quote_admin_only(self):
        import datetime
        today=datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=6))).date()
        i=self.create(kind='monthly',fee_minor=50000,anchor_day=31,cycle_end='2099-01-31')
        self.db.execute('UPDATE customers SET cycle_end=?,anchor_day=?,extra_days=3 WHERE id=?',(today.isoformat(),today.day,i));self.db.commit()
        path='/billing/grace/'+str(i)
        before=self.path.read_bytes()
        self.assertEqual(self.call(path,token='')[0],401)
        self.assertEqual(self.call(path,token=self.viewer)[0],403)
        self.assertEqual(self.call(path,'POST',data={})[0],405)
        self.assertEqual(self.call(path,HTTPS='off')[0],403)
        for bad in ('','0','01','-1','1/2','9223372036854775808'):
            self.assertEqual(self.call('/billing/grace/'+bad)[0],400)
        status,v=self.call(path)
        self.assertEqual((status,v['customer_id'],v['monthly_minor'],v['posted_balance_minor'],v['payable_minor']),(200,i,50000,0,50000))
        self.assertEqual(v['grace_until'],(today+datetime.timedelta(days=3)).isoformat())
        self.assertEqual(self.path.read_bytes(),before)
        self.db.execute('UPDATE customers SET blocked=1 WHERE id=?',(i,));self.db.commit()
        self.assertEqual(self.call(path)[0],409)
    def test_deferred_billing_contract(self):
        i=self.create(kind='monthly',fee_minor=30000,anchor_day=31,cycle_end='2099-01-31')
        path='/billing/deferred/'+str(i)
        action='/billing/defer'
        origin={'HTTP_ORIGIN':'https://192.168.1.1'}
        data=dict(customer_id=i,expected_cycle_end='2099-01-31',key='defer-fixture')
        self.assertEqual(self.call(path,token='')[0],401)
        self.assertEqual(self.call(path,token=self.viewer)[0],403)
        self.assertEqual(self.call(path,'POST',data={})[0],405)
        self.assertEqual(self.call(action)[0],405)
        for bad in ('','0','01','-1','1/2','9223372036854775808'):
            self.assertEqual(self.call('/billing/deferred/'+bad)[0],400)
        self.assertEqual(self.call('/billing/deferred/999')[0],404)
        self.assertEqual(self.call(action,'POST',data=data)[0],403)
        self.assertEqual(self.call(action,'POST',data=data,token=self.viewer,**origin)[0],403)
        self.assertEqual(self.call(action,'POST',data=data,HTTP_ORIGIN='https://evil.invalid')[0],403)
        self.assertEqual(self.call(action,'POST',data={**data,'expected_cycle_end':'2099-02-30'},**origin)[0],400)
        before=self.path.read_bytes()
        self.assertEqual(self.call(path)[1]['unpaid_periods'],0)
        self.assertEqual(self.path.read_bytes(),before)
        status,v=self.call(action,'POST',data=data,**origin)
        self.assertEqual((status,v['cycle_end'],v['unpaid_periods'],v['balance_minor'],v['replayed']),(200,'2099-02-28',1,30000,False))
        self.assertTrue(self.call(action,'POST',data=data,**origin)[1]['replayed'])
        self.assertEqual(self.call(action,'POST',data={**data,'key':'stale'},**origin)[0],409)
        self.assertEqual(self.call(action,'POST',data={**data,'key':'early','expected_cycle_end':'2099-02-28'},**origin)[0],409)
        payment=self.payment(i,months=0,amount_minor=10000,key='partial')
        self.assertEqual(self.call('/payments/apply','POST',data=payment)[0],200)
        v=self.call(path)[1]
        self.assertEqual((v['unpaid_periods'],v['partial_periods'],v['unpaid_minor']),(1,1,20000))
        self.assertEqual(self.call(action,'POST',data=data,**origin)[1]['balance_minor'],20000)
        self.assertEqual(self.db.execute("SELECT count(*) FROM admin_audit WHERE action='/billing/defer'").fetchone()[0],1)
        self.db.execute('UPDATE customers SET blocked=1 WHERE id=?',(i,));self.db.commit()
        self.assertTrue(self.call(path)[1]['blocked'])
        self.assertEqual(self.call(action,'POST',data=data,**origin)[0],409)
        self.assertEqual(self.call('/payments/apply','POST',data={**payment,'amount_minor':20000,'key':'rest'})[0],200)
        self.assertEqual(self.call(path)[1]['unpaid_periods'],0)
        self.assertEqual(self.db.execute('SELECT blocked FROM customers WHERE id=?',(i,)).fetchone()[0],1)
        self.assertEqual(self.db.execute('SELECT count(*) FROM payments').fetchone()[0],0)
    def test_deferred_billing_audit_rollback(self):
        i=self.create(kind='monthly',fee_minor=30000,anchor_day=31,cycle_end='2099-01-31')
        self.db.execute("CREATE TRIGGER fail_defer_audit BEFORE INSERT ON admin_audit BEGIN SELECT RAISE(ABORT,'fixture'); END")
        self.db.commit()
        self.assertEqual(self.call('/billing/defer','POST',data=dict(customer_id=i,expected_cycle_end='2099-01-31',key='rollback'),HTTP_ORIGIN='https://192.168.1.1')[0],500)
        self.assertEqual(self.db.execute('SELECT count(*) FROM ledger_events').fetchone()[0],0)
        self.assertEqual(self.db.execute('SELECT cycle_end FROM customers WHERE id=?',(i,)).fetchone()[0],'2099-01-31')
    def test_personal_inventory_authorization(self):
        path='/devices/personal'
        self.assertEqual(self.call(path,token='')[0],401)
        self.assertEqual(self.call(path,token=self.viewer)[0],403)
        self.assertEqual(self.call(path,token=self.expired)[0],401)
        self.assertEqual(self.call(path,token=self.revoked)[0],401)
        self.assertEqual(self.call(path,'POST',data={})[0],405)
        self.assertEqual(self.call(path,SERVER_ADDR='10.77.30.1',REMOTE_ADDR='10.77.30.2')[0],403)
        self.assertEqual(self.call(path,QUERY_STRING='bridge=br-subscriber')[0],400)
    def test_duplicate_json_member(self):
        self.assertEqual(self.call('/customers/archive','POST',raw=b'{"id":1,"id":2}')[0],400)

if __name__ == '__main__':
    unittest.main()
