-- Draft v4: local admin bootstrap and bounded login state.
PRAGMA foreign_keys=ON;
BEGIN IMMEDIATE;
CREATE TABLE admin_credentials(
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 username TEXT NOT NULL CHECK(length(username) BETWEEN 1 AND 64),
 salt BLOB NOT NULL CHECK(length(salt)=16),
 verifier BLOB NOT NULL CHECK(length(verifier)=32),
 failed INTEGER NOT NULL DEFAULT 0 CHECK(failed BETWEEN 0 AND 5),
 retry_at INTEGER NOT NULL DEFAULT 0
);
PRAGMA user_version=4;
COMMIT;
