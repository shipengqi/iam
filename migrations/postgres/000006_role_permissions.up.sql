-- 角色-权限多对多关联：rbac.PolicyStore 通过它把 permission(resource, action) 关联到 role.code。
CREATE TABLE IF NOT EXISTS role_permissions (
    tenant_id     VARCHAR(36) NOT NULL REFERENCES tenants(id),
    role_id       VARCHAR(36) NOT NULL REFERENCES roles(id),
    permission_id VARCHAR(36) NOT NULL REFERENCES permissions(id),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, role_id, permission_id)
);

CREATE INDEX IF NOT EXISTS idx_role_permissions_permission
    ON role_permissions (tenant_id, permission_id);
