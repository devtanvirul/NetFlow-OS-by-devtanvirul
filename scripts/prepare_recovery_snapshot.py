#!/usr/bin/env python3
"""Prepare a private, offline v5 recovery candidate; never restore onto a router."""
import argparse
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import tempfile
from upgrade_audit_snapshot import INDEXES, missing_indexes, no_sidecars

ROOT = Path(__file__).resolve().parents[1]

def private_dir(path):
    st = path.lstat()
    if (not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid()
            or stat.S_IMODE(st.st_mode) != 0o700):
        raise ValueError("directory must be private")

def schema(db):
    return db.execute("SELECT type,name,tbl_name,sql FROM sqlite_master "
                      "WHERE name NOT IN (?,?) ORDER BY type,name", tuple(INDEXES)).fetchall()

def validate(db):
    if (db.execute("PRAGMA user_version").fetchone() != (5,)
            or db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]
            or db.execute("PRAGMA foreign_key_check").fetchone() is not None):
        raise ValueError("incompatible or damaged recovery snapshot")
    # Use the checked-in schema, including immutability triggers. Refuse unknown
    # objects rather than running a destructive statement against arbitrary SQL.
    with sqlite3.connect(":memory:") as reference:
        for path in sorted((ROOT / "db").glob("00*.sql")):
            reference.executescript(path.read_text())
        if reference.execute("PRAGMA user_version").fetchone() != (5,):
            raise ValueError("unexpected reference schema")
        if len(reference.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()) != 11:
            raise ValueError("unexpected reference table count")
        if schema(db) != schema(reference):
            raise ValueError("snapshot schema differs from supported complete v5")
    missing_indexes(db)  # optional canonical indexes may be absent

def fingerprint(st):
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)

def prepare(source, destination):
    source, destination = Path(source).absolute(), Path(destination).absolute()
    private_dir(source.parent)
    private_dir(destination.parent)
    if os.path.lexists(destination) or not no_sidecars(source) or not no_sidecars(destination):
        raise ValueError("existing destination or SQLite sidecar")
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    tmp = None
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                or stat.S_IMODE(before.st_mode) != 0o600 or before.st_nlink != 1):
            raise ValueError("source must be a private regular snapshot")
        out, tmp = tempfile.mkstemp(prefix=".recovery-", dir=destination.parent)
        with os.fdopen(out, "wb") as target, os.fdopen(os.dup(fd), "rb") as original:
            shutil.copyfileobj(original, target, 1024 * 1024)
            target.flush()
            os.fsync(target.fileno())
        if (fingerprint(before) != fingerprint(os.fstat(fd))
                or fingerprint(before) != fingerprint(source.lstat())
                or not no_sidecars(source)):
            raise ValueError("snapshot changed during copy")
        db = sqlite3.connect(tmp)
        try:
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA foreign_keys=ON")
            validate(db)
            if db.execute("PRAGMA journal_mode=DELETE").fetchone() != ("delete",):
                raise ValueError("cannot create standalone recovery copy")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("PRAGMA secure_delete=ON")
            db.execute("BEGIN IMMEDIATE")
            count = sum(db.execute("SELECT count(*) FROM " + table).fetchone()[0]
                        for table in ("admin_sessions", "admin_credentials"))
            db.execute("DELETE FROM admin_sessions")
            db.execute("DELETE FROM admin_credentials")
            if db.total_changes != count:
                raise ValueError("unexpected changes during recovery preparation")
            db.commit()
            db.execute("VACUUM")
            validate(db)
            for table in ("admin_sessions", "admin_credentials"):
                if db.execute("SELECT count(*) FROM " + table).fetchone() != (0,):
                    raise ValueError("old admin authentication retained")
        finally:
            db.close()
        if not no_sidecars(Path(tmp)):
            raise ValueError("recovery candidate has sidecars")
        with open(tmp, "rb") as ready:
            os.fsync(ready.fileno())
        if not no_sidecars(destination):
            raise ValueError("destination sidecar appeared")
        os.link(tmp, destination, follow_symlinks=False)
        os.unlink(tmp)
        tmp = None
        directory = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        os.close(fd)
        if tmp is not None:
            for suffix in ("", "-journal", "-wal", "-shm"):
                try:
                    os.unlink(tmp + suffix)
                except FileNotFoundError:
                    pass

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline-recovery-copy", required=True, action="store_true",
                        help="assert closed standalone off-router backup and private directories")
    parser.add_argument("source")
    parser.add_argument("destination")
    args = parser.parse_args()
    try:
        prepare(args.source, args.destination)
    except (OSError, ValueError, sqlite3.Error):
        parser.exit(1, "recovery preparation refused; do not deploy any output\n")
    print("Private recovery candidate prepared; new local admin setup required. No deployment.")

if __name__ == "__main__":
    main()
