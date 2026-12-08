-- Draft v2; apply only to the disposable v1 development database.
PRAGMA foreign_keys=ON;
BEGIN IMMEDIATE;
CREATE TABLE ledger_events (
 id INTEGER PRIMARY KEY,
 customer_id INTEGER NOT NULL REFERENCES customers(id),
 request_key TEXT NOT NULL UNIQUE,
 payload TEXT NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN ('payment','renew','undo')),
 recorded_at INTEGER NOT NULL,
 charge_minor INTEGER NOT NULL,
 receipt_minor INTEGER NOT NULL,
 method TEXT NOT NULL CHECK(method IN ('','cash','bkash')),
 transaction_ref TEXT NOT NULL DEFAULT '',
 balance_before INTEGER NOT NULL,
 balance_after INTEGER NOT NULL,
 end_before TEXT NOT NULL,
 end_after TEXT NOT NULL,
 reversal_of INTEGER UNIQUE REFERENCES ledger_events(id),
 CHECK(balance_after=balance_before+charge_minor-receipt_minor),
 CHECK((kind='undo' AND reversal_of IS NOT NULL AND charge_minor<=0 AND receipt_minor<=0)
    OR (kind!='undo' AND reversal_of IS NULL AND charge_minor>=0 AND receipt_minor>=0)),
 CHECK((receipt_minor=0 AND method='') OR (receipt_minor!=0 AND method IN ('cash','bkash')))
);
CREATE INDEX ledger_customer ON ledger_events(customer_id,id);
CREATE UNIQUE INDEX ledger_bkash_ref ON ledger_events(transaction_ref COLLATE NOCASE)
 WHERE method='bkash' AND receipt_minor>0 AND transaction_ref!='';
CREATE TRIGGER ledger_no_update BEFORE UPDATE ON ledger_events BEGIN SELECT RAISE(ABORT,'immutable ledger'); END;
CREATE TRIGGER ledger_no_delete BEFORE DELETE ON ledger_events BEGIN SELECT RAISE(ABORT,'immutable ledger'); END;
PRAGMA user_version=2;
COMMIT;
