-- R-05：签名密钥环按租户隔离。此前 jwks_keys 全局共用一把 active key，
-- 而 discovery 的 issuer 是 per-tenant 的——资源端按 issuer 取 JWKS 后
-- 会跨租户接受 token。本迁移把 active 唯一约束收窄到租户内。
-- 历史密钥回填到空租户（系统环），不删除，开发阶段无需兼容旧签发行为。
ALTER TABLE jwks_keys
    ADD COLUMN IF NOT EXISTS tenant_id VARCHAR(64) NOT NULL DEFAULT '';

DROP INDEX IF EXISTS uq_jwks_active;
CREATE UNIQUE INDEX IF NOT EXISTS uq_jwks_tenant_active
    ON jwks_keys (tenant_id, status) WHERE status = 'active';
CREATE INDEX IF NOT EXISTS idx_jwks_tenant ON jwks_keys (tenant_id);
