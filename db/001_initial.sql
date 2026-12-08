-- NetFlow OS schema draft v1. Host validation only; no router installation.
PRAGMA foreign_keys=ON;
BEGIN;
CREATE TABLE customers(
 id INTEGER PRIMARY KEY, name TEXT NOT NULL CHECK(length(trim(name))>0),
 kind TEXT NOT NULL CHECK(kind IN ('free','monthly')),
 fee_minor INTEGER NOT NULL DEFAULT 0 CHECK(fee_minor>=0),
 anchor_day INTEGER CHECK(anchor_day BETWEEN 1 AND 31),
 cycle_end TEXT, extra_days INTEGER NOT NULL DEFAULT 0 CHECK(extra_days>=0),
 blocked INTEGER NOT NULL DEFAULT 0 CHECK(blocked IN (0,1)),
 down_kbps INTEGER NOT NULL DEFAULT 0 CHECK(down_kbps>=0),
 up_kbps INTEGER NOT NULL DEFAULT 0 CHECK(up_kbps>=0),
 CHECK((kind='free' AND fee_minor=0 AND anchor_day IS NULL AND cycle_end IS NULL AND extra_days=0)
 OR (kind='monthly' AND anchor_day IS NOT NULL AND cycle_end IS NOT NULL))
);
CREATE TABLE devices(
 mac TEXT PRIMARY KEY NOT NULL CHECK(length(mac)=17 AND mac GLOB '[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]'),
 customer_id INTEGER REFERENCES customers(id) ON DELETE RESTRICT,
 state TEXT NOT NULL CHECK(state IN ('pending','approved','blocked')),
 CHECK(state!='approved' OR customer_id IS NOT NULL)
);
CREATE INDEX devices_customer ON devices(customer_id);
CREATE TABLE payments(
 id INTEGER PRIMARY KEY, customer_id INTEGER NOT NULL REFERENCES customers(id),
 request_key TEXT NOT NULL UNIQUE CHECK(length(request_key)>0),
 amount_minor INTEGER NOT NULL CHECK(amount_minor>0),
 method TEXT NOT NULL CHECK(method IN ('cash','bkash')),
 transaction_ref TEXT, recorded_at INTEGER NOT NULL,
 reversal_of INTEGER UNIQUE REFERENCES payments(id),
 CHECK(reversal_of IS NULL OR reversal_of!=id)
);
CREATE INDEX payments_customer ON payments(customer_id,recorded_at);
CREATE TABLE usage_buckets(
 customer_id INTEGER NOT NULL REFERENCES customers(id),
 period TEXT NOT NULL CHECK(period IN ('day','week','month','year')),
 bucket_start TEXT NOT NULL, down_bytes INTEGER NOT NULL CHECK(down_bytes>=0),
 up_bytes INTEGER NOT NULL CHECK(up_bytes>=0),
 PRIMARY KEY(customer_id,period,bucket_start)
) WITHOUT ROWID;
PRAGMA user_version=1;
COMMIT;
