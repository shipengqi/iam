-- R-05：签名密钥环按租户隔离（MySQL 无部分索引，用 generated column 条件唯一）。
ALTER TABLE jwks_keys
    ADD COLUMN tenant_id VARCHAR(64) NOT NULL DEFAULT '' AFTER kid,
    ADD COLUMN active_slot VARCHAR(130)
        GENERATED ALWAYS AS (CASE WHEN status = 'active' THEN CONCAT(tenant_id, ':active') ELSE NULL END) STORED;

CREATE UNIQUE INDEX uq_jwks_tenant_active ON jwks_keys (active_slot);
CREATE INDEX idx_jwks_tenant ON jwks_keys (tenant_id);
