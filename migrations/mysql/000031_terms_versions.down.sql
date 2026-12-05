SET @drop_user_fk = IF((SELECT COUNT(*) FROM information_schema.table_constraints WHERE table_schema = DATABASE() AND table_name = 'user_terms_acceptances' AND constraint_name = 'fk_terms_acceptance_user') > 0, 'ALTER TABLE user_terms_acceptances DROP FOREIGN KEY fk_terms_acceptance_user', 'SELECT 1');
PREPARE stmt FROM @drop_user_fk; EXECUTE stmt; DEALLOCATE PREPARE stmt;
SET @drop_version_fk = IF((SELECT COUNT(*) FROM information_schema.table_constraints WHERE table_schema = DATABASE() AND table_name = 'user_terms_acceptances' AND constraint_name = 'fk_terms_acceptance_version') > 0, 'ALTER TABLE user_terms_acceptances DROP FOREIGN KEY fk_terms_acceptance_version', 'SELECT 1');
PREPARE stmt FROM @drop_version_fk; EXECUTE stmt; DEALLOCATE PREPARE stmt;
DROP TABLE IF EXISTS user_terms_acceptances;
DROP TABLE IF EXISTS terms_versions;
