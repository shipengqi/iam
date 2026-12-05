SET @drop_uq = IF((SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = 'apps' AND index_name = 'uq_apps_service_account') > 0, 'DROP INDEX uq_apps_service_account ON apps', 'SELECT 1');
PREPARE stmt FROM @drop_uq; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @drop_col = IF((SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'apps' AND column_name = 'service_account_id') > 0, 'ALTER TABLE apps DROP COLUMN service_account_id', 'SELECT 1');
PREPARE stmt FROM @drop_col; EXECUTE stmt; DEALLOCATE PREPARE stmt;
