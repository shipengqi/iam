-- 回滚前先撤销所有 pending TOTP：旧约束要求每个用户最多一条未撤销 TOTP，
-- 若保留 pending 与 active 并存，uk_totp_current 无法重建。
UPDATE recovery_batches rb
JOIN authenticators a
  ON a.tenant_id = rb.tenant_id AND a.id = rb.authenticator_id
SET rb.revoked_at = CURRENT_TIMESTAMP(6)
WHERE rb.revoked_at IS NULL
  AND a.kind = 'totp' AND a.status = 'pending' AND a.revoked_at IS NULL;
UPDATE authenticators SET status = 'revoked', revoked_at = CURRENT_TIMESTAMP(6), secret_ciphertext = ''
WHERE kind = 'totp' AND status = 'pending' AND revoked_at IS NULL;
ALTER TABLE authenticators
    DROP INDEX uk_totp_active,
    DROP COLUMN active_totp_user,
    ADD COLUMN current_totp_user VARCHAR(36)
        GENERATED ALWAYS AS (IF(kind = 'totp' AND revoked_at IS NULL, user_id, NULL)) STORED,
    ADD CONSTRAINT uk_totp_current UNIQUE (tenant_id, current_totp_user);
