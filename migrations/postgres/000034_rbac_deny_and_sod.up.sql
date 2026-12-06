-- RBAC deny 优先：权限点显式声明 allow/deny，缺省为 allow。
ALTER TABLE permissions
    ADD COLUMN effect VARCHAR(16) NOT NULL DEFAULT 'allow';

ALTER TABLE permissions
    ADD CONSTRAINT chk_permissions_effect CHECK (effect IN ('allow', 'deny'));

-- 职责分离：互斥角色对按 ID 字典序存储，避免 (a,b)/(b,a) 双写。
CREATE TABLE role_exclusions (
    id          VARCHAR(36) PRIMARY KEY,
    tenant_id   VARCHAR(36) NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    role_a_id   VARCHAR(36) NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    role_b_id   VARCHAR(36) NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_role_exclusions_pair UNIQUE (tenant_id, role_a_id, role_b_id),
    CONSTRAINT ck_role_exclusions_distinct CHECK (role_a_id <> role_b_id)
);
