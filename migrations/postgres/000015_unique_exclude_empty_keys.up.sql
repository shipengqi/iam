-- 用户唯一键排除空字符串：000001 的索引条件是 `phone IS NOT NULL AND deleted_at IS NULL`，
-- 但 IdP JIT 开户常不提供手机号/邮箱，多个用户会以 phone='' / email='' 并存，
-- 空字符串被当成有效唯一值而撞 duplicate key（全量测试并行写 t_test 时必现）。
-- 空字符串与 NULL 语义一致：都表示「该用户没有这个标识」，不应参与唯一约束。

DROP INDEX IF EXISTS idx_users_tenant_phone;
DROP INDEX IF EXISTS idx_users_tenant_email;
DROP INDEX IF EXISTS idx_users_tenant_username;

CREATE UNIQUE INDEX idx_users_tenant_phone ON users(tenant_id, phone)
    WHERE phone IS NOT NULL AND phone <> '' AND deleted_at IS NULL;
CREATE UNIQUE INDEX idx_users_tenant_email ON users(tenant_id, email)
    WHERE email IS NOT NULL AND email <> '' AND deleted_at IS NULL;
CREATE UNIQUE INDEX idx_users_tenant_username ON users(tenant_id, username)
    WHERE username IS NOT NULL AND username <> '' AND deleted_at IS NULL;
