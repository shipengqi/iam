-- OIDC 签名密钥环：DB 持久化，供多实例共享同一把 active key。
-- private_key 用 IDP_ENCRYPTION_KEY 经 platform/secret AES-GCM 加密（enc:v1: 前缀）；
-- 未配置加密密钥时为明文 PEM——仅限本地开发，生产必须配置。
CREATE TABLE IF NOT EXISTS jwks_keys (
    kid         VARCHAR(64) PRIMARY KEY,
    private_key TEXT NOT NULL,
    public_key  TEXT NOT NULL,
    algorithm   VARCHAR(16) NOT NULL DEFAULT 'RS256',
    status      VARCHAR(16) NOT NULL DEFAULT 'active',
    version     BIGINT NOT NULL DEFAULT 1,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 同时只有一把 active key（部分唯一索引）。
CREATE UNIQUE INDEX IF NOT EXISTS uq_jwks_active ON jwks_keys (status) WHERE status = 'active';
CREATE INDEX IF NOT EXISTS idx_jwks_status ON jwks_keys (status);
