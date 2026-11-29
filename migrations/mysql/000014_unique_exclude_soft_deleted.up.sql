-- 唯一约束排除软删行：删除实体后同一业务键应可重建。
-- MySQL 8 不支持部分索引，用生成列模拟 PG 000014 的 WHERE deleted_at IS NULL
-- 部分唯一索引：生成列仅在 deleted_at IS NULL 时取业务键值，否则为 NULL，
-- 而 MySQL 唯一索引不约束多行 NULL —— 多条软删行可共存，活跃行仍保持唯一。
-- 000001 的全量唯一约束保证历史上同一业务键至多一行，故无需重复数据收敛。

-- tenants.code
ALTER TABLE tenants DROP INDEX code;
ALTER TABLE tenants
    ADD COLUMN code_active VARCHAR(64) GENERATED ALWAYS AS (IF(deleted_at IS NULL, code, NULL)) STORED,
    ADD UNIQUE KEY uq_tenants_code_active (code_active);

-- orgs (tenant_id, code)
ALTER TABLE orgs DROP INDEX uk_orgs_tenant_code;
ALTER TABLE orgs
    ADD COLUMN code_active VARCHAR(64) GENERATED ALWAYS AS (IF(deleted_at IS NULL, code, NULL)) STORED,
    ADD UNIQUE KEY uq_orgs_tenant_code_active (tenant_id, code_active);

-- roles (tenant_id, org_id, code)
ALTER TABLE roles DROP INDEX uk_roles_tenant_org_code;
ALTER TABLE roles
    ADD COLUMN code_active VARCHAR(64) GENERATED ALWAYS AS (IF(deleted_at IS NULL, code, NULL)) STORED,
    ADD UNIQUE KEY uq_roles_tenant_org_code_active (tenant_id, org_id, code_active);

-- users：PG 000001 已是部分索引，MySQL 侧需同样排除软删行。
ALTER TABLE users DROP INDEX uk_users_phone;
ALTER TABLE users DROP INDEX uk_users_email;
ALTER TABLE users DROP INDEX uk_users_username;
ALTER TABLE users
    ADD COLUMN phone_active VARCHAR(32) GENERATED ALWAYS AS (IF(deleted_at IS NULL, phone, NULL)) STORED,
    ADD COLUMN email_active VARCHAR(255) GENERATED ALWAYS AS (IF(deleted_at IS NULL, email, NULL)) STORED,
    ADD COLUMN username_active VARCHAR(64) GENERATED ALWAYS AS (IF(deleted_at IS NULL, username, NULL)) STORED,
    ADD UNIQUE KEY uq_users_phone_active (tenant_id, phone_active),
    ADD UNIQUE KEY uq_users_email_active (tenant_id, email_active),
    ADD UNIQUE KEY uq_users_username_active (tenant_id, username_active);
