-- 外部身份源与 SCIM 供应令牌（字段与 Postgres 版本对齐）。
CREATE TABLE identity_providers (
    id          VARCHAR(64) NOT NULL PRIMARY KEY,
    tenant_id   VARCHAR(36) NOT NULL,
    `key`       VARCHAR(64) NOT NULL,
    type        VARCHAR(20) NOT NULL,
    name        VARCHAR(255) NOT NULL,
    config      JSON NOT NULL,
    status      VARCHAR(20) NOT NULL DEFAULT 'active',
    created_at  DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at  DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    CONSTRAINT fk_idp_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id),
    UNIQUE KEY uk_idp_tenant_key (tenant_id, `key`),
    KEY idx_idp_tenant (tenant_id, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE scim_tokens (
    id           VARCHAR(64) NOT NULL PRIMARY KEY,
    tenant_id    VARCHAR(36) NOT NULL,
    name         VARCHAR(255) NOT NULL,
    prefix       VARCHAR(32) NOT NULL,
    token_hash   VARCHAR(64) NOT NULL UNIQUE,
    created_at   DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    last_used_at DATETIME(6) NULL,
    revoked_at   DATETIME(6) NULL,
    CONSTRAINT fk_scim_token_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id),
    KEY idx_scim_token_tenant (tenant_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
