-- Down 只回退 schema 形状；不删除已经确认过的绑定事实（证据保留）。
DROP INDEX IF EXISTS idx_identities_source_subject;
CREATE UNIQUE INDEX IF NOT EXISTS identities_tenant_id_provider_external_id_key
    ON identities (tenant_id, provider, external_id);
ALTER TABLE users DROP COLUMN IF EXISTS email_verified_at;
ALTER TABLE users DROP COLUMN IF EXISTS phone_verified_at;
ALTER TABLE identities DROP COLUMN IF EXISTS source_namespace;
ALTER TABLE identities DROP COLUMN IF EXISTS status;
