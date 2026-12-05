-- R-06/R-10：OAuth 授权同意记录。每租户每用户每客户端只保留一条 active 授权；
-- scopes 为增量同意后的完整集合。撤销是幂等的 revoked_at 标记，不删历史。
CREATE TABLE IF NOT EXISTS oauth_grants (
    id         VARCHAR(64) PRIMARY KEY,
    tenant_id  VARCHAR(64) NOT NULL,
    user_id    VARCHAR(64) NOT NULL,
    client_id  VARCHAR(128) NOT NULL,
    scopes     TEXT NOT NULL,
    granted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at TIMESTAMPTZ,
    version    BIGINT NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_grant_active
    ON oauth_grants (tenant_id, user_id, client_id) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_grant_user ON oauth_grants (tenant_id, user_id);
