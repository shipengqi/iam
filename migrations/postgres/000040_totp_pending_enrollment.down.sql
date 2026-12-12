-- 回滚前先撤销所有 pending TOTP：旧约束要求每个用户最多一条未撤销 TOTP，
-- 若保留 pending 与 active 并存，uk_totp_current 无法重建。
UPDATE recovery_batches SET revoked_at = now()
WHERE revoked_at IS NULL AND authenticator_id IN (
    SELECT id FROM authenticators
    WHERE kind = 'totp' AND status = 'pending' AND revoked_at IS NULL
);
UPDATE authenticators SET status = 'revoked', revoked_at = now(), secret_ciphertext = ''
WHERE kind = 'totp' AND status = 'pending' AND revoked_at IS NULL;
DROP INDEX IF EXISTS uk_totp_active;
CREATE UNIQUE INDEX IF NOT EXISTS uk_totp_current
    ON authenticators(tenant_id, user_id)
    WHERE kind = 'totp' AND revoked_at IS NULL;
