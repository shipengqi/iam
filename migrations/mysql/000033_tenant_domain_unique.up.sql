-- MySQL 没有 partial index；用 generated column 表达「未删除租户的域名唯一」。
-- 生成列没有对应 Go 实体字段，所有读写都显式列名，不受影响。

UPDATE tenants
SET domain = NULL
WHERE domain IS NOT NULL AND TRIM(domain) = '';

UPDATE tenants
SET domain = LOWER(TRIM(domain))
WHERE domain IS NOT NULL;

ALTER TABLE tenants
    ADD COLUMN active_domain VARCHAR(255)
        GENERATED ALWAYS AS (
            CASE WHEN deleted_at IS NULL AND domain IS NOT NULL AND domain <> ''
                 THEN domain ELSE NULL END
        ) VIRTUAL;

ALTER TABLE tenants
    ADD UNIQUE KEY uk_tenants_active_domain (active_domain);
