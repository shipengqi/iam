-- R-26/B6：账号删除请求与保留期。请求行在用户硬删后仍保留为审计事实。
CREATE TABLE IF NOT EXISTS deletion_requests (
    id VARCHAR(64) PRIMARY KEY,
    tenant_id VARCHAR(36) NOT NULL,
    user_id VARCHAR(36) NOT NULL,
    requested_at TIMESTAMPTZ NOT NULL,
    retain_until TIMESTAMPTZ NOT NULL,
    status VARCHAR(16) NOT NULL,
    completed_at TIMESTAMPTZ
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_deletion_requests_pending
    ON deletion_requests (tenant_id, user_id) WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS idx_deletion_requests_due
    ON deletion_requests (status, retain_until);
