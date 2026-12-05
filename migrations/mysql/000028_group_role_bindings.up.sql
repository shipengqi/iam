-- R-08/B3：组 → 角色绑定（MySQL 用 generated column 表达“当前有效”唯一约束）。
CREATE TABLE IF NOT EXISTS group_role_bindings (
    id         VARCHAR(36) PRIMARY KEY,
    tenant_id  VARCHAR(36) NOT NULL,
    group_id   VARCHAR(36) NOT NULL,
    role_id    VARCHAR(36) NOT NULL,
    org_id     VARCHAR(36),
    inherit    BOOLEAN NOT NULL DEFAULT false,
    revoked_at DATETIME(6),
    expires_at DATETIME(6),
    active_slot VARCHAR(114)
        GENERATED ALWAYS AS (CASE WHEN revoked_at IS NULL
            THEN CONCAT(tenant_id, ':', group_id, ':', role_id) ELSE NULL END) STORED,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE UNIQUE INDEX uq_group_role_binding_active ON group_role_bindings (active_slot);
CREATE INDEX idx_group_role_binding_group ON group_role_bindings (tenant_id, group_id);
