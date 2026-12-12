-- AUTH-07: 自助重绑 TOTP 时，旧 active 认证器必须保留到新 pending 确认成功。
-- 旧约束禁止任何第二条未撤销 TOTP，收窄为「每个用户最多一条 active」；
-- pending 仍由 Save 在同一事务内替换，确认成功时再撤销旧 active。
ALTER TABLE authenticators
    DROP INDEX uk_totp_current,
    DROP COLUMN current_totp_user,
    ADD COLUMN active_totp_user VARCHAR(36)
        GENERATED ALWAYS AS (IF(kind = 'totp' AND status = 'active' AND revoked_at IS NULL, user_id, NULL)) STORED,
    ADD UNIQUE INDEX uk_totp_active (tenant_id, active_totp_user);
