-- 允许同一外部身份经历「绑定 → 解绑 → 重新绑定 → 再次解绑」：
-- MySQL 8 无部分索引，用生成列仅在 status='active' 时产出 external_id（revoked 为 NULL，不参与唯一约束）。
ALTER TABLE identities
    DROP INDEX idx_identities_source_subject,
    ADD COLUMN active_external_id VARCHAR(255)
        GENERATED ALWAYS AS (IF(status = 'active', external_id, NULL)) STORED,
    ADD UNIQUE INDEX idx_identities_source_subject (tenant_id, provider, source_namespace, active_external_id);
