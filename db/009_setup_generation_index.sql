-- Compatible optional v5 index. Fresh initialization only; existing database
-- upgrades require an offline backup, validation and explicit authorization.
BEGIN IMMEDIATE;
CREATE INDEX IF NOT EXISTS setup_generation_audit_idx
 ON admin_audit(action,substr(subject,1,65),subject,actor)
 WHERE action IN ('setup_apply_intent','setup_generation_intent');
COMMIT;
