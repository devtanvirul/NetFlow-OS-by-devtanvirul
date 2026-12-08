"""Opt-in isolated CGI audit test; requires root and an exact static lab binary.
No native UCI/helper, network, or router access. An absent helper must reject.
"""
import os
import tempfile
import sqlite3
import pathlib
import subprocess
import shutil
import json
import hashlib
import time
import secrets
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
assert len(sys.argv) == 2 and os.geteuid() == 0
binary = pathlib.Path(sys.argv[1]).resolve(strict=True)
chroot = shutil.which('chroot')
assert binary.is_file() and chroot
with tempfile.TemporaryDirectory(prefix='nf-cgi-isolated-') as x:
    root = pathlib.Path(x)
    state = root / 'etc/netflow'
    state.mkdir(parents=True, mode=0o700)
    (state / '.native-uci-lab').touch(mode=0o600)
    (root / 'dev').mkdir()
    (root / 'dev/null').touch(mode=0o600)
    shutil.copy2(binary, root / 'admin-api')
    db = state / 'netflow.sqlite'
    token = secrets.token_hex(32)
    digest = hashlib.sha256(token.encode()).digest()
    g = '1' * 64
    with sqlite3.connect(db) as d:
        for f in sorted((ROOT / 'db').glob('*.sql')):
            d.executescript(f.read_text())
        d.execute('INSERT INTO admin_sessions VALUES(?,?,?,?,?)',
                  (digest, 'fixture', 'admin', int(time.time()) + 600, 0))
    db.chmod(0o600)

    def call(data, auth=True):
        body = json.dumps(data, separators=(',', ':'))
        env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'HTTPS': 'on',
               'SERVER_ADDR': '192.168.1.1', 'REMOTE_ADDR': '192.168.1.2',
               'REQUEST_METHOD': 'POST', 'PATH_INFO': '/setup/lab-apply',
               'HTTP_ORIGIN': 'https://192.168.1.1', 'CONTENT_TYPE': 'application/json',
               'CONTENT_LENGTH': str(len(body))}
        if auth:
            env['HTTP_AUTHORIZATION'] = 'Bearer ' + token
        r = subprocess.run([chroot, str(root), '/admin-api'], input=body,
                           text=True, env=env, capture_output=True, timeout=5)
        assert r.returncode == 0, (r.returncode, r.stderr)
        return int(r.stdout.splitlines()[0].split()[1])

    def rows():
        with sqlite3.connect(db) as d:
            return d.execute('SELECT actor,action,subject FROM admin_audit ORDER BY id').fetchall()

    assert call({'generation_id': g}, False) == 401 and not rows()
    assert call({}) == 400 and not rows()
    with sqlite3.connect(db) as d:
        d.execute('UPDATE admin_sessions SET revoked=1')
    assert call({'generation_id': g}) == 401 and not rows()
    with sqlite3.connect(db) as d:
        d.execute('UPDATE admin_sessions SET revoked=0,expires_at=1')
    assert call({'generation_id': g}) == 401 and not rows()
    with sqlite3.connect(db) as d:
        d.execute('UPDATE admin_sessions SET expires_at=?', (int(time.time()) + 600,))
        d.execute("CREATE TRIGGER fail_generation BEFORE INSERT ON admin_audit WHEN NEW.action='setup_generation_intent' BEGIN SELECT RAISE(ABORT,'fixture'); END")
    assert call({'generation_id': g}) == 500 and not rows()
    with sqlite3.connect(db) as d:
        d.execute('DROP TRIGGER fail_generation')
    assert call({'generation_id': g}) == 409
    r = rows()
    assert len(r) == 3 and [v[1] for v in r] == ['setup_apply_intent', 'setup_generation_intent', 'setup_apply_rejected']
    tx = r[0][2]
    assert all(v[0] == 'fixture' for v in r) and r[1][2] == tx + ':' + g and r[2][2] == tx and len(tx) == 64
    assert all(token not in v[2] and digest.hex() not in v[2] for v in r)
    print('PASS: exact static CGI in disposable chroot: unauthorized, missing generation, revoked, expired, failed audit insert atomic rollback, durable binding and absent helper rejection')
