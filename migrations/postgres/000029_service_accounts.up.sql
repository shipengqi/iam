-- R-09/B3：机器身份。登记 client_credentials 的 confidential app 即 service account，
-- 其 svc_ subject 存于 apps.service_account_id，用于 role_bindings.user_id。
ALTER TABLE apps ADD COLUMN IF NOT EXISTS service_account_id VARCHAR(36);

-- 同一租户内 service_account_id 唯一（NULL 不参与唯一性）。
CREATE UNIQUE INDEX IF NOT EXISTS uq_apps_service_account
    ON apps (tenant_id, service_account_id) WHERE service_account_id IS NOT NULL;

-- 机器主体不在 users 表，放宽 role_bindings.user_id 的用户外键；
-- membership 外键仍保证组织绑定必须是真实成员，tenant 级绑定改由 admin 校验 subject。
ALTER TABLE role_bindings DROP CONSTRAINT IF EXISTS role_bindings_user_id_fkey;
