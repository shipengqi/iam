-- 标准 SCIM 2.0 元数据（字段与 Postgres 版本对齐）。
CREATE TABLE scim_groups (
    id           VARCHAR(36) NOT NULL PRIMARY KEY,
    tenant_id    VARCHAR(36) NOT NULL,
    external_id  VARCHAR(255) NULL,
    display_name VARCHAR(255) NOT NULL,
    version      BIGINT NOT NULL DEFAULT 1,
    created_at   DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at   DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    deleted_at   DATETIME(6) NULL,
    CONSTRAINT fk_scim_group_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id),
    UNIQUE KEY uk_scim_group_external (tenant_id, external_id),
    KEY idx_scim_group_tenant (tenant_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE scim_group_members (
    tenant_id   VARCHAR(36) NOT NULL,
    group_id    VARCHAR(36) NOT NULL,
    member_id   VARCHAR(36) NOT NULL,
    member_type VARCHAR(16) NOT NULL,
    created_at  DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (tenant_id, group_id, member_id, member_type),
    CONSTRAINT fk_scim_member_group FOREIGN KEY (group_id) REFERENCES scim_groups(id),
    CONSTRAINT fk_scim_member_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id),
    KEY idx_scim_group_members_member (tenant_id, member_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE scim_user_ext (
    tenant_id   VARCHAR(36) NOT NULL,
    user_id     VARCHAR(36) NOT NULL,
    external_id VARCHAR(255) NULL,
    version     BIGINT NOT NULL DEFAULT 1,
    created_at  DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at  DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    deleted_at  DATETIME(6) NULL,
    PRIMARY KEY (tenant_id, user_id),
    CONSTRAINT fk_scim_user_ext_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id),
    CONSTRAINT fk_scim_user_ext_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    UNIQUE KEY uk_scim_user_ext_external (tenant_id, external_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
