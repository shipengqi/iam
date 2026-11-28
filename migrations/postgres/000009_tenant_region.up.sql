-- 租户地域亲和：非空时只能在匹配 REGION 的部署集群中登录/读取配置。
ALTER TABLE tenants
    ADD COLUMN IF NOT EXISTS region VARCHAR(32) NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_tenants_region ON tenants (region);
