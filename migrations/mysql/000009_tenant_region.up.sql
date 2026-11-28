-- 租户地域亲和：非空时只能在匹配 REGION 的部署集群中登录/读取配置。
ALTER TABLE tenants
    ADD COLUMN region VARCHAR(32) NOT NULL DEFAULT '',
    ADD KEY idx_tenants_region (region);
