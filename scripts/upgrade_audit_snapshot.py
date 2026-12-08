#!/usr/bin/env python3
"""Host-only copy upgrade of a closed private SQLite v5 backup. Never run on a router."""
import argparse
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import tempfile

INDEXES = {
    'setup_audit_outcome_idx': """CREATE INDEX setup_audit_outcome_idx
ON admin_audit(subject,action,actor)
WHERE action IN ('setup_apply_intent','setup_tx_confirmed','setup_tx_rolledback')""",
    'setup_generation_audit_idx': """CREATE INDEX setup_generation_audit_idx
ON admin_audit(action,substr(subject,1,65),subject,actor)
WHERE action IN ('setup_apply_intent','setup_generation_intent')""",
}


def missing_indexes(db):
    """Accept only the known index definitions; never replace a conflicting object."""
    missing = []
    for name, expected in INDEXES.items():
        row = db.execute('SELECT type,tbl_name,sql FROM sqlite_master WHERE name=? COLLATE NOCASE', (name,)).fetchone()
        if row is None:
            missing.append(expected)
        elif (row[:2] != ('index', 'admin_audit') or row[2] is None
              or ' '.join(row[2].split()) != ' '.join(expected.split())):
            raise ValueError('conflicting named audit index')
    return missing

def no_sidecars(path):
    return not any(os.path.lexists(str(path)+s) for s in ('-wal','-shm','-journal'))

def upgrade(source, destination):
    source, destination = Path(source).absolute(), Path(destination).absolute()
    parent = destination.parent
    st = parent.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700:
        raise ValueError('destination directory must be private')
    if os.path.lexists(destination) or not no_sidecars(destination) or not no_sidecars(source):
        raise ValueError('existing destination or SQLite sidecar')
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    tmp = None
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid() or stat.S_IMODE(before.st_mode) != 0o600 or before.st_nlink != 1:
            raise ValueError('source must be a private regular snapshot')
        out, tmp = tempfile.mkstemp(prefix='.audit-upgrade-', dir=parent)
        with os.fdopen(out,'wb') as target, os.fdopen(os.dup(fd),'rb') as original:
            shutil.copyfileobj(original,target,1024*1024)
            target.flush()
            os.fsync(target.fileno())
        after = os.fstat(fd)
        if (before.st_size,before.st_mtime_ns,before.st_ctime_ns) != (after.st_size,after.st_mtime_ns,after.st_ctime_ns) or not no_sidecars(source):
            raise ValueError('snapshot changed while copying')
        db=sqlite3.connect(tmp)
        try:
            db.execute('PRAGMA trusted_schema=OFF')
            if (db.execute('PRAGMA user_version').fetchone() != (5,)
                    or db.execute('PRAGMA quick_check').fetchall() != [('ok',)]
                    or db.execute('PRAGMA foreign_key_check').fetchone() is not None):
                raise ValueError('incompatible or damaged snapshot')
            if db.execute("SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('customers','devices','payments','ledger_events','admin_sessions','admin_audit','accounting_settings')").fetchone() != (7,):
                raise ValueError('incomplete v5 schema')
            missing = missing_indexes(db)
            if not missing:
                raise ValueError('snapshot already has both audit indexes')
            if db.execute('PRAGMA journal_mode=DELETE').fetchone() != ('delete',):
                raise ValueError('cannot create standalone copy')
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            for statement in missing:
                db.execute(statement)
            if missing_indexes(db):
                raise ValueError('audit index verification failed')
            db.commit()
            if (db.execute('PRAGMA integrity_check').fetchall() != [('ok',)]
                    or db.execute('PRAGMA foreign_key_check').fetchone() is not None
                    or db.execute('PRAGMA user_version').fetchone() != (5,)):
                raise ValueError('upgraded copy failed verification')
        finally:
            db.close()
        with open(tmp,'rb') as ready:
            os.fsync(ready.fileno())
        os.link(tmp,destination,follow_symlinks=False)
        os.unlink(tmp)
        tmp = None
        directory = os.open(parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        os.close(fd)
        if tmp is not None:
            for suffix in ('','-journal','-wal','-shm'):
                try:
                    os.unlink(tmp+suffix)
                except FileNotFoundError:
                    pass

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--offline-snapshot',action='store_true',required=True,
                   help='assert source is a closed, standalone off-router backup')
    p.add_argument('source')
    p.add_argument('destination')
    args=p.parse_args()
    try:
        upgrade(args.source,args.destination)
    except (OSError,ValueError,sqlite3.Error):
        p.exit(1,'snapshot upgrade refused; original unchanged\n')
    print('Verified new indexed v5 snapshot; original unchanged. No deployment.')

if __name__=='__main__':
    main()
