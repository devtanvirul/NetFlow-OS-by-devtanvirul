-- Optional compatible v5 index; fresh initialization only. Existing DBs
-- remain byte-for-byte untouched by the initializer. No change to rows/version.
BEGIN IMMEDIATE;
CREATE INDEX IF NOT EXISTS setup_audit_outcome_idx
 ON admin_audit(subject,action,actor)
 WHERE action IN ('setup_apply_intent','setup_tx_confirmed','setup_tx_rolledback');
COMMIT;
