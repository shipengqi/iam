-- 外部身份源与 SCIM 供应令牌（租户级隔离）。
CREATE TABLE identity_providers (
    id          VARCHAR(64) PRIMARY KEY,
    tenant_id   VARCHAR(36) NOT NULL REFERENCES tenants(id),
    key         VARCHAR(64) NOT NULL,
    type        VARCHAR(20) NOT NULL,
    name        VARCHAR(255) NOT NULL,
    config      JSONB NOT NULL,
    status      VARCHAR(20) NOT NULL DEFAULT 'active',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, key)
);
CREATE INDEX idx_idp_tenant ON identity_providers(tenant_id, status);

CREATE TABLE scim_tokens (
    id           VARCHAR(64) PRIMARY KEY,
    tenant_id    VARCHAR(36) NOT NULL REFERENCES tenants(id),
    name         VARCHAR(255) NOT NULL,
    prefix       VARCHAR(32) NOT NULL,
    token_hash   VARCHAR(64) NOT NULL UNIQUE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at TIMESTAMPTZ,
    revoked_at   TIMESTAMPTZ
);
CREATE INDEX idx_scim_token_tenant ON scim_tokens(tenant_id);
