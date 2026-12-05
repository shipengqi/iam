-- R-09/B3：机器身份。MySQL 的 role_bindings 只有 composite membership FK，
-- tenant 级绑定（membership_id NULL）不触发它，无需放宽；只需 apps 列。
SET @sa_sql = IF((SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'apps' AND column_name = 'service_account_id') = 0, 'ALTER TABLE apps ADD COLUMN service_account_id VARCHAR(36) NULL', 'SELECT 1');
PREPARE stmt FROM @sa_sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @uq_sql = IF((SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = 'apps' AND index_name = 'uq_apps_service_account') = 0, 'CREATE UNIQUE INDEX uq_apps_service_account ON apps (tenant_id, service_account_id)', 'SELECT 1');
PREPARE stmt FROM @uq_sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;
