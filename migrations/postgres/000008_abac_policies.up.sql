-- 细粒度 ABAC 策略：条件为 JSON 条件树，effect=allow|deny，deny 显式优先。
CREATE TABLE IF NOT EXISTS abac_policies (
    id             VARCHAR(64) PRIMARY KEY,
    tenant_id      VARCHAR(36) NOT NULL REFERENCES tenants(id),
    name           VARCHAR(255) NOT NULL,
    effect         VARCHAR(10) NOT NULL,
    resource       VARCHAR(255) NOT NULL,
    action         VARCHAR(64) NOT NULL,
    condition_json JSONB NOT NULL DEFAULT '{}',
    priority       INTEGER NOT NULL DEFAULT 0,
    enabled        BOOLEAN NOT NULL DEFAULT true,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at     TIMESTAMPTZ,
    CONSTRAINT ck_abac_effect CHECK (effect IN ('allow', 'deny'))
);

CREATE INDEX IF NOT EXISTS idx_abac_policies_tenant ON abac_policies (tenant_id, enabled);
