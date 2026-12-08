-- Development migration v3. Apply after v1 and v2 to a disposable database only.
PRAGMA foreign_keys=ON;
BEGIN IMMEDIATE;
ALTER TABLE customers ADD COLUMN contact TEXT NOT NULL DEFAULT '';
ALTER TABLE customers ADD COLUMN archived INTEGER NOT NULL DEFAULT 0 CHECK(archived IN (0,1));
CREATE TABLE admin_sessions(
 digest BLOB PRIMARY KEY NOT NULL CHECK(length(digest)=32),
 actor TEXT NOT NULL CHECK(length(actor) BETWEEN 1 AND 64),
 role TEXT NOT NULL CHECK(role IN ('admin','viewer')),
 expires_at INTEGER NOT NULL,
 revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0,1))
) WITHOUT ROWID;
CREATE TABLE admin_audit(
 id INTEGER PRIMARY KEY, actor TEXT NOT NULL, action TEXT NOT NULL,
 subject TEXT NOT NULL, recorded_at INTEGER NOT NULL
);
CREATE TRIGGER audit_no_update BEFORE UPDATE ON admin_audit BEGIN SELECT RAISE(ABORT,'immutable audit'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON admin_audit BEGIN SELECT RAISE(ABORT,'immutable audit'); END;
PRAGMA user_version=3;
COMMIT;
