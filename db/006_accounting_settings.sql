-- Additive v5 extension: preserves existing billing, session and usage schema.
-- Apply once using the offline migration procedure; idempotent for older v5 DBs.
BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS accounting_settings(
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 collection_seconds INTEGER NOT NULL CHECK(typeof(collection_seconds)='integer' AND collection_seconds IN (5,10,15,30,60)),
 checkpoint_seconds INTEGER NOT NULL CHECK(typeof(checkpoint_seconds)='integer' AND checkpoint_seconds IN (30,60,120,300) AND checkpoint_seconds>=collection_seconds)
);
INSERT OR IGNORE INTO accounting_settings VALUES(1,15,60);
COMMIT;
