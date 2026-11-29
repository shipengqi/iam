-- 回滚：恢复 000001 的全量唯一约束（重新包含软删行）。
DROP INDEX IF EXISTS uq_roles_tenant_org_code_active;
DROP INDEX IF EXISTS uq_orgs_tenant_code_active;
DROP INDEX IF EXISTS uq_tenants_code_active;

ALTER TABLE roles ADD CONSTRAINT roles_tenant_id_org_id_code_key UNIQUE (tenant_id, org_id, code);
ALTER TABLE orgs ADD CONSTRAINT orgs_tenant_id_code_key UNIQUE (tenant_id, code);
ALTER TABLE tenants ADD CONSTRAINT tenants_code_key UNIQUE (code);
