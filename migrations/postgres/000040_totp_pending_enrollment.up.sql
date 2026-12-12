-- AUTH-07: 自助重绑 TOTP 时，旧 active 认证器必须保留到新 pending 确认成功。
-- 旧约束禁止任何第二条未撤销 TOTP，收窄为「每个用户最多一条 active」；
-- pending 仍由 Save 在同一事务内替换，确认成功时再撤销旧 active。
DROP INDEX IF EXISTS uk_totp_current;
CREATE UNIQUE INDEX IF NOT EXISTS uk_totp_active
    ON authenticators(tenant_id, user_id)
    WHERE kind = 'totp' AND status = 'active' AND revoked_at IS NULL;
