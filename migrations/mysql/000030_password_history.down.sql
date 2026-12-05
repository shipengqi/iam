SET @drop_fk = IF((SELECT COUNT(*) FROM information_schema.table_constraints WHERE table_schema = DATABASE() AND table_name = 'password_history' AND constraint_name = 'fk_password_history_user') > 0, 'ALTER TABLE password_history DROP FOREIGN KEY fk_password_history_user', 'SELECT 1');
PREPARE stmt FROM @drop_fk; EXECUTE stmt; DEALLOCATE PREPARE stmt;
DROP TABLE IF EXISTS password_history;
