-- RBAC deny 优先：权限点显式声明 allow/deny，缺省为 allow。
ALTER TABLE permissions
    ADD COLUMN effect VARCHAR(16) NOT NULL DEFAULT 'allow',
    ADD CONSTRAINT chk_permissions_effect CHECK (effect IN ('allow', 'deny'));

CREATE TABLE role_exclusions (
    id          VARCHAR(36) PRIMARY KEY,
    tenant_id   VARCHAR(36) NOT NULL,
    role_a_id   VARCHAR(36) NOT NULL,
    role_b_id   VARCHAR(36) NOT NULL,
    created_at  DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    UNIQUE KEY uq_role_exclusions_pair (tenant_id, role_a_id, role_b_id),
    CONSTRAINT ck_role_exclusions_distinct CHECK (role_a_id <> role_b_id),
    CONSTRAINT fk_role_exclusions_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
    CONSTRAINT fk_role_exclusions_role_a FOREIGN KEY (role_a_id) REFERENCES roles(id) ON DELETE CASCADE,
    CONSTRAINT fk_role_exclusions_role_b FOREIGN KEY (role_b_id) REFERENCES roles(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
