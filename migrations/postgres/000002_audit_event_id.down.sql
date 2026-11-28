DROP INDEX IF EXISTS idx_audit_event;
ALTER TABLE audit_logs DROP COLUMN IF EXISTS event_id;
