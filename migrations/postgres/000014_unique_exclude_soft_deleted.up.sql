-- 唯一约束排除软删行：删除实体后同一业务键（code / username / phone / email）
-- 应可重建。000001 的 UNIQUE(tenant_id, code) 等全量约束把软删行也算进去，
-- 导致管理台「删除后重建同名角色/组织/租户」撞 duplicate key 报 500。
-- users 在 000001 已是部分唯一索引（WHERE ... AND deleted_at IS NULL），无需改。
-- PostgreSQL 原生支持部分索引，直接删除全量约束、建带 WHERE 的唯一索引。

-- tenants.code（列级 UNIQUE 生成的约束名是 tenants_code_key）
ALTER TABLE tenants DROP CONSTRAINT IF EXISTS tenants_code_key;
CREATE UNIQUE INDEX uq_tenants_code_active ON tenants(code) WHERE deleted_at IS NULL;

-- orgs (tenant_id, code)
ALTER TABLE orgs DROP CONSTRAINT IF EXISTS orgs_tenant_id_code_key;
CREATE UNIQUE INDEX uq_orgs_tenant_code_active ON orgs(tenant_id, code) WHERE deleted_at IS NULL;

-- roles (tenant_id, org_id, code)
ALTER TABLE roles DROP CONSTRAINT IF EXISTS roles_tenant_id_org_id_code_key;
CREATE UNIQUE INDEX uq_roles_tenant_org_code_active ON roles(tenant_id, org_id, code) WHERE deleted_at IS NULL;
