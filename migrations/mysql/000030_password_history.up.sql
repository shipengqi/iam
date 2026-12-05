-- R-24/B6：密码历史。只保存哈希指纹，用户删除时级联清理。
CREATE TABLE IF NOT EXISTS password_history (
    id VARCHAR(64) NOT NULL PRIMARY KEY,
    tenant_id VARCHAR(36) NOT NULL,
    user_id VARCHAR(36) NOT NULL,
    hash TEXT NOT NULL,
    algorithm VARCHAR(32) NOT NULL,
    created_at DATETIME(6) NOT NULL,
    INDEX idx_password_history_user (tenant_id, user_id, created_at DESC),
    CONSTRAINT fk_password_history_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
