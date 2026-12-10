-- 应用级登录页品牌 overlay：只存应用要覆盖的字段，缺省字段回落租户已发布品牌。
-- 与 tenant_brandings 同构：config_json/version/published_at = 已发布，
-- draft_json/draft_version = 草稿（公开端点不可见）。
-- 不做 backfill：没有行的应用天然回落租户品牌。
CREATE TABLE IF NOT EXISTS app_brandings (
    id            VARCHAR(36) PRIMARY KEY,
    tenant_id     VARCHAR(36) NOT NULL,
    app_id        VARCHAR(36) NOT NULL,
    config_json   JSON NOT NULL DEFAULT (JSON_OBJECT()),
    version       INT NOT NULL DEFAULT 1,
    published_at  DATETIME(6),
    draft_json    JSON NOT NULL DEFAULT (JSON_OBJECT()),
    draft_version INT NOT NULL DEFAULT 0,
    created_at    DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at    DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    CONSTRAINT fk_app_branding_app FOREIGN KEY (tenant_id, app_id) REFERENCES apps(tenant_id, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE UNIQUE INDEX uk_app_branding ON app_brandings (tenant_id, app_id);
