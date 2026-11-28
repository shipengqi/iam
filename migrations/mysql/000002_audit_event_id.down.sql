DROP INDEX idx_audit_event ON audit_logs;
ALTER TABLE audit_logs DROP COLUMN event_id;
