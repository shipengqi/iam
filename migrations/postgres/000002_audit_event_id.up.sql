-- 审计事件幂等键：至少一次投递下同一事件只落库一次。
ALTER TABLE audit_logs ADD COLUMN event_id VARCHAR(64);
CREATE UNIQUE INDEX idx_audit_event ON audit_logs(tenant_id, event_id) WHERE event_id IS NOT NULL;
