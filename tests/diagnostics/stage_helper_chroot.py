"""Opt-in actual lab stage-helper test in a disposable host chroot.

No UCI, firewall commands, native OpenWrt, network or router access. A private
regular file supplies 32 host-random bytes per call in lieu of /dev/urandom
(the unprivileged container may not create devices). Not an entropy test.
"""
import fcntl
import hashlib
import os
import pathlib
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
FILES = ('network', 'wireless', 'firewall', 'dhcp', 'opennds')


def main():
    assert len(sys.argv) == 2 and os.geteuid() == 0
    binary = pathlib.Path(sys.argv[1]).resolve(strict=True)
    chroot = shutil.which('chroot')
    assert chroot and shutil.which('flock')
    with tempfile.TemporaryDirectory(prefix='nf-stage-helper-') as directory:
        root = pathlib.Path(directory)
        state = root / 'etc/netflow'
        state.mkdir(parents=True, mode=0o700)
        journal = state / 'uci-journal'
        journal.mkdir(mode=0o700)
        live = root / 'etc/config'
        live.mkdir(mode=0o700)
        writers = root / 'tmp/nf-stage-writers'
        writers.mkdir(parents=True, mode=0o700)
        for marker in ('release-enabled', '.native-uci-lab'):
            (state / marker).touch(mode=0o600)
        (root / 'dev').mkdir()
        entropy = root / 'dev/urandom'
        shutil.copy2(binary, root / 'stage-helper')
        db = state / 'netflow.sqlite'
        owners = [hashlib.sha256(secrets.token_bytes(32)).hexdigest() for _ in range(4)]
        owner, viewer, expired, revoked = owners
        with sqlite3.connect(db) as d:
            for f in sorted((ROOT / 'db').glob('*.sql')):
                d.executescript(f.read_text())
            for digest, role, expiry, dead in ((owner, 'admin', 600, 0), (viewer, 'viewer', 600, 0),
                                               (expired, 'admin', -1, 0), (revoked, 'admin', 600, 1)):
                d.execute('INSERT INTO admin_sessions VALUES(?,?,?,?,?)',
                          (bytes.fromhex(digest), 'fixture', role, int(time.time()) + expiry, dead))
        db.chmod(0o600)
        baseline = {name: ('live ' + name).encode() for name in FILES}
        for name, content in baseline.items():
            (live / name).write_bytes(content)
            (live / name).chmod(0o600)
        frame = journal / 'stage.generation'

        def prepare(who, label):
            prep = secrets.token_hex(32)
            path = writers / (who + '.' + prep)
            path.mkdir(mode=0o700)
            values = {name: (label + ' ' + name).encode() for name in FILES}
            for name, content in values.items():
                (path / name).write_bytes(content)
                (path / name).chmod(0o600)
            return prep, path, values

        def run(who, prep, lock_path=writers, entropy_ok=True):
            entropy.unlink(missing_ok=True)
            if entropy_ok:
                entropy.write_bytes(os.urandom(32))
                entropy.chmod(0o600)
            args = [chroot, str(root), '/stage-helper', 'stage-http', who, prep]
            if lock_path is not None:
                args = ['/bin/sh', '-c', 'exec 9<"$1"; flock -x -n 9 || exit 90; shift; exec "$@"',
                        'stage-test', str(lock_path), *args]
            return subprocess.run(args, capture_output=True, text=True, timeout=5)

        def deny(who, prep, **kw):
            previous = frame.read_bytes() if frame.exists() else None
            r = run(who, prep, **kw)
            assert r.returncode == 1 and not r.stdout, (r.returncode, r.stderr)
            assert (frame.read_bytes() if frame.exists() else None) == previous

        def accept(who, prep, path, values):
            r = run(who, prep)
            assert r.returncode == 0 and re.fullmatch('[0-9a-f]{64}\n', r.stdout), (r.returncode, r.stderr)
            generation = r.stdout.strip()
            blob = frame.read_bytes()
            assert blob[:132] == b'NFG2' + who.encode() + generation.encode()
            pos = 132
            for name in FILES:
                length = int.from_bytes(blob[pos:pos+4], 'little')
                pos += 4
                assert length == len(values[name]) and blob[pos:pos+length] == values[name]
                pos += length
            assert pos == len(blob) and not path.exists() and not (journal / 'stage.unready').exists()
            return generation

        prep, path, values = prepare(owner, 'first')
        deny(owner, prep, lock_path=None)
        deny(owner, prep, lock_path=live)
        assert path.exists() and not frame.exists()
        (state / '.native-uci-lab').unlink()
        deny(owner, prep)
        (state / '.native-uci-lab').touch(mode=0o600)
        fd = os.open(journal, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            deny(owner, prep)
        finally:
            os.close(fd)
        first = accept(owner, prep, path, values)
        for who in (viewer, expired, revoked, 'f'*64):
            prep, path, _ = prepare(who, 'denied')
            deny(who, prep)
            assert path.exists()
        prep, path, values = prepare(owner, 'no entropy')
        deny(owner, prep, entropy_ok=False)
        assert not path.exists()
        # Real interrupted producer holding the namespace lock; no helper ran.
        abandoned = writers / (owner + '.' + secrets.token_hex(32))
        child = subprocess.Popen(['/bin/sh', '-c',
                                  'exec 9<"$1"; flock -x 9; mkdir -m 700 "$2"; echo ready; exec sleep 60',
                                  'writer', str(writers), str(abandoned)], stdout=subprocess.PIPE, text=True)
        try:
            assert child.stdout.readline().strip() == 'ready' and abandoned.is_dir()
            probe = os.open(writers, os.O_RDONLY | os.O_DIRECTORY)
            try:
                try:
                    fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    pass
                else:
                    raise AssertionError('producer lock not held')
            finally:
                os.close(probe)
        finally:
            child.kill()
            child.wait(timeout=5)
            child.stdout.close()
        prep, path, values = prepare(owner, 'second')
        second = accept(owner, prep, path, values)
        assert second != first and not abandoned.exists()
        assert not list(writers.iterdir())
        assert {name: (live / name).read_bytes() for name in FILES} == baseline
        assert not (journal / 'live.pending').exists()
        with sqlite3.connect(db) as d:
            assert d.execute('SELECT count(*) FROM admin_audit').fetchone() == (0,)
        print('PASS: real stage helper chroot: FD9 gate, marker and journal-lock denial, session role/expiry/revocation, missing entropy, killed writer cleanup, exact bound frame, unchanged live files')


if __name__ == '__main__':
    main()
