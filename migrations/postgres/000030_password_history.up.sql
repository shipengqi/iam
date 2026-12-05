-- R-24/B6：密码历史。只保存哈希指纹，用户删除时级联清理。
CREATE TABLE IF NOT EXISTS password_history (
    id VARCHAR(64) PRIMARY KEY,
    tenant_id VARCHAR(36) NOT NULL,
    user_id VARCHAR(36) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    hash TEXT NOT NULL,
    algorithm VARCHAR(32) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_password_history_user
    ON password_history (tenant_id, user_id, created_at DESC);
