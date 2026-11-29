-- 回滚：恢复 000001 的「仅排除 NULL 与软删」条件（空字符串重新参与唯一约束）。
DROP INDEX IF EXISTS idx_users_tenant_phone;
DROP INDEX IF EXISTS idx_users_tenant_email;
DROP INDEX IF EXISTS idx_users_tenant_username;

CREATE UNIQUE INDEX idx_users_tenant_phone ON users(tenant_id, phone)
    WHERE phone IS NOT NULL AND deleted_at IS NULL;
CREATE UNIQUE INDEX idx_users_tenant_email ON users(tenant_id, email)
    WHERE email IS NOT NULL AND deleted_at IS NULL;
CREATE UNIQUE INDEX idx_users_tenant_username ON users(tenant_id, username)
    WHERE username IS NOT NULL AND deleted_at IS NULL;
