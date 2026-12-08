-- Optional additive v5 extension; existing databases require approved offline migration.
BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS portal_settings(
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 grace_title TEXT NOT NULL CHECK(typeof(grace_title)='text' AND length(CAST(grace_title AS BLOB))<=240),
 grace_message TEXT NOT NULL CHECK(typeof(grace_message)='text' AND length(CAST(grace_message AS BLOB))<=1200),
 CHECK((grace_title='' AND grace_message='') OR (length(trim(grace_title))>0 AND length(trim(grace_message))>0))
);
INSERT OR IGNORE INTO portal_settings VALUES(1,'','');
COMMIT;
