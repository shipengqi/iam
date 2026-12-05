-- R-06/R-10：OAuth 授权同意记录（MySQL 用 generated column 做条件唯一）。
CREATE TABLE IF NOT EXISTS oauth_grants (
    id         VARCHAR(64) PRIMARY KEY,
    tenant_id  VARCHAR(64) NOT NULL,
    user_id    VARCHAR(64) NOT NULL,
    client_id  VARCHAR(128) NOT NULL,
    scopes     TEXT NOT NULL,
    granted_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    revoked_at DATETIME(6),
    active_slot VARCHAR(268)
        GENERATED ALWAYS AS (CASE WHEN revoked_at IS NULL THEN CONCAT(tenant_id, ':', user_id, ':', client_id) ELSE NULL END) STORED,
    version    BIGINT NOT NULL DEFAULT 1,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE UNIQUE INDEX uq_grant_active ON oauth_grants (active_slot);
CREATE INDEX idx_grant_user ON oauth_grants (tenant_id, user_id);
