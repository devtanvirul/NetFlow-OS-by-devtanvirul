-- Development v5: durable per-customer cumulative counter checkpoints.
PRAGMA foreign_keys=ON;
BEGIN IMMEDIATE;
CREATE TABLE usage_checkpoints(
 customer_id INTEGER PRIMARY KEY REFERENCES customers(id),
 generation INTEGER NOT NULL CHECK(generation>0),
 sampled_at INTEGER NOT NULL CHECK(sampled_at>=0),
 up_bytes INTEGER NOT NULL CHECK(up_bytes>=0),
 down_bytes INTEGER NOT NULL CHECK(down_bytes>=0)
);
PRAGMA user_version=5;
COMMIT;
