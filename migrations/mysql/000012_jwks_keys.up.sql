-- OIDC 签名密钥环：DB 持久化，供多实例共享同一把 active key。
CREATE TABLE IF NOT EXISTS jwks_keys (
    kid         VARCHAR(64) PRIMARY KEY,
    private_key TEXT NOT NULL,
    public_key  TEXT NOT NULL,
    algorithm   VARCHAR(16) NOT NULL DEFAULT 'RS256',
    status      VARCHAR(16) NOT NULL DEFAULT 'active',
    version     BIGINT NOT NULL DEFAULT 1,
    created_at  DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at  DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
