-- 应用自助注册的权限点目录（与 IAM 管理面 permissions 表分表）。
--
-- 为什么分表：permissions 是 IAM 自己的管理权限点（含 console:admin 这类通配），
-- 应用权限点属于「应用声明的能力目录」，命名空间与生命周期都不同，混表会让
-- 通配语义泄漏到应用侧。
--
-- apps 表只有 uk_apps_tenant_client (tenant_id, client_id)，外键需要被引用列
-- 有唯一索引，因此先补 (tenant_id, id)。
ALTER TABLE apps ADD CONSTRAINT uk_apps_tenant_id UNIQUE (tenant_id, id);

CREATE TABLE IF NOT EXISTS app_permission_points (
    id            VARCHAR(36) PRIMARY KEY,
    tenant_id     VARCHAR(36) NOT NULL,
    app_id        VARCHAR(36) NOT NULL,
    code          VARCHAR(128) NOT NULL,
    name          VARCHAR(255) NOT NULL,
    description   VARCHAR(512),
    risk_level    VARCHAR(16) NOT NULL DEFAULT 'low',
    status        VARCHAR(16) NOT NULL DEFAULT 'active',
    manifest_hash VARCHAR(64) NOT NULL,
    version       BIGINT NOT NULL DEFAULT 1,
    created_at    DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at    DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    CONSTRAINT ck_point_risk CHECK (risk_level IN ('low','medium','high')),
    CONSTRAINT ck_point_status CHECK (status IN ('active','deprecated')),
    CONSTRAINT fk_point_app FOREIGN KEY (tenant_id, app_id) REFERENCES apps(tenant_id, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE UNIQUE INDEX uk_app_point ON app_permission_points (tenant_id, app_id, code);
CREATE INDEX idx_point_app ON app_permission_points (tenant_id, app_id, status);
