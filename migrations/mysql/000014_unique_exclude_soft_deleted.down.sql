-- 回滚：恢复 000001 的全量唯一约束（重新包含软删行）。
ALTER TABLE users
    DROP INDEX uq_users_phone_active,
    DROP INDEX uq_users_email_active,
    DROP INDEX uq_users_username_active,
    DROP COLUMN phone_active,
    DROP COLUMN email_active,
    DROP COLUMN username_active;
ALTER TABLE users
    ADD UNIQUE KEY uk_users_phone (tenant_id, phone),
    ADD UNIQUE KEY uk_users_email (tenant_id, email),
    ADD UNIQUE KEY uk_users_username (tenant_id, username);

ALTER TABLE roles
    DROP INDEX uq_roles_tenant_org_code_active,
    DROP COLUMN code_active;
ALTER TABLE roles ADD UNIQUE KEY uk_roles_tenant_org_code (tenant_id, org_id, code);

ALTER TABLE orgs
    DROP INDEX uq_orgs_tenant_code_active,
    DROP COLUMN code_active;
ALTER TABLE orgs ADD UNIQUE KEY uk_orgs_tenant_code (tenant_id, code);

ALTER TABLE tenants
    DROP INDEX uq_tenants_code_active,
    DROP COLUMN code_active;
ALTER TABLE tenants ADD UNIQUE KEY code (code);
