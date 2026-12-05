-- R-26/B6：账号删除请求与保留期。MySQL 用 generated column 表达 PG 部分唯一索引。
CREATE TABLE IF NOT EXISTS deletion_requests (
    id VARCHAR(64) NOT NULL PRIMARY KEY,
    tenant_id VARCHAR(36) NOT NULL,
    user_id VARCHAR(36) NOT NULL,
    requested_at DATETIME(6) NOT NULL,
    retain_until DATETIME(6) NOT NULL,
    status VARCHAR(16) NOT NULL,
    completed_at DATETIME(6) NULL,
    pending_slot VARCHAR(36) GENERATED ALWAYS AS (CASE WHEN status = 'pending' THEN user_id END) STORED,
    UNIQUE KEY uq_deletion_requests_pending (tenant_id, pending_slot),
    KEY idx_deletion_requests_due (status, retain_until)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
