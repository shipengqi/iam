-- 细粒度 ABAC 策略：条件为 JSON 条件树，effect=allow|deny，deny 显式优先。
CREATE TABLE IF NOT EXISTS abac_policies (
    id             VARCHAR(64) NOT NULL,
    tenant_id      VARCHAR(36) NOT NULL,
    name           VARCHAR(255) NOT NULL,
    effect         VARCHAR(10) NOT NULL,
    resource       VARCHAR(255) NOT NULL,
    action         VARCHAR(64) NOT NULL,
    condition_json JSON NOT NULL,
    priority       INT NOT NULL DEFAULT 0,
    enabled        TINYINT(1) NOT NULL DEFAULT 1,
    created_at     DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at     DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    deleted_at     DATETIME(6),
    PRIMARY KEY (id),
    KEY idx_abac_policies_tenant (tenant_id, enabled),
    CONSTRAINT fk_abac_policies_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
