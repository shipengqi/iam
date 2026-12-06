-- 域名驱动租户发现要求域名是唯一的租户标识。空串归一为 NULL，
-- 大小写归一为小写；软删除租户不占用域名，可重新绑定给其他租户。

UPDATE tenants
SET domain = NULL
WHERE domain IS NOT NULL AND btrim(domain) = '';

UPDATE tenants
SET domain = lower(btrim(domain))
WHERE domain IS NOT NULL;

CREATE UNIQUE INDEX uk_tenants_active_domain
    ON tenants (lower(domain))
    WHERE domain IS NOT NULL AND domain <> '' AND deleted_at IS NULL;
