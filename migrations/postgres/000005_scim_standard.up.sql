-- 标准 SCIM 2.0 元数据：独立 Group 资源、嵌套组成员与用户扩展属性。
CREATE TABLE scim_groups (
    id           VARCHAR(36) PRIMARY KEY,
    tenant_id    VARCHAR(36) NOT NULL REFERENCES tenants(id),
    external_id  VARCHAR(255),
    display_name VARCHAR(255) NOT NULL,
    version      BIGINT NOT NULL DEFAULT 1,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at   TIMESTAMPTZ
);
CREATE INDEX idx_scim_group_tenant ON scim_groups(tenant_id);
CREATE UNIQUE INDEX idx_scim_group_external ON scim_groups(tenant_id, external_id)
    WHERE external_id IS NOT NULL AND deleted_at IS NULL;

CREATE TABLE scim_group_members (
    tenant_id   VARCHAR(36) NOT NULL REFERENCES tenants(id),
    group_id    VARCHAR(36) NOT NULL REFERENCES scim_groups(id),
    member_id   VARCHAR(36) NOT NULL,
    member_type VARCHAR(16) NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, group_id, member_id, member_type)
);
CREATE INDEX idx_scim_group_members_member ON scim_group_members(tenant_id, member_id);

CREATE TABLE scim_user_ext (
    tenant_id   VARCHAR(36) NOT NULL REFERENCES tenants(id),
    user_id     VARCHAR(36) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    external_id VARCHAR(255),
    version     BIGINT NOT NULL DEFAULT 1,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at  TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, user_id)
);
CREATE UNIQUE INDEX idx_scim_user_ext_external ON scim_user_ext(tenant_id, external_id)
    WHERE external_id IS NOT NULL AND deleted_at IS NULL;
