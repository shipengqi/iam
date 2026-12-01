-- MySQL DDL commits independently; guard every column for recovery/re-execution.
SET @c1_sql = IF((SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'apps' AND column_name = 'client_type') = 0, 'ALTER TABLE apps ADD COLUMN client_type VARCHAR(20) NOT NULL DEFAULT ''public''', 'SELECT 1');
PREPARE c1_stmt FROM @c1_sql; EXECUTE c1_stmt; DEALLOCATE PREPARE c1_stmt;
SET @c1_sql = IF((SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'apps' AND column_name = 'token_endpoint_auth_method') = 0, 'ALTER TABLE apps ADD COLUMN token_endpoint_auth_method VARCHAR(32) NOT NULL DEFAULT ''none''', 'SELECT 1');
PREPARE c1_stmt FROM @c1_sql; EXECUTE c1_stmt; DEALLOCATE PREPARE c1_stmt;
SET @c1_sql = IF((SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'apps' AND column_name = 'scopes') = 0, 'ALTER TABLE apps ADD COLUMN scopes JSON NOT NULL DEFAULT (JSON_ARRAY(''openid'',''profile''))', 'SELECT 1');
PREPARE c1_stmt FROM @c1_sql; EXECUTE c1_stmt; DEALLOCATE PREPARE c1_stmt;
SET @c1_sql = IF((SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'apps' AND column_name = 'resource_audiences') = 0, 'ALTER TABLE apps ADD COLUMN resource_audiences JSON NOT NULL DEFAULT (JSON_ARRAY(''iam-userinfo''))', 'SELECT 1');
PREPARE c1_stmt FROM @c1_sql; EXECUTE c1_stmt; DEALLOCATE PREPARE c1_stmt;
SET @c1_sql = IF((SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'apps' AND column_name = 'post_logout_redirect_uris') = 0, 'ALTER TABLE apps ADD COLUMN post_logout_redirect_uris JSON NOT NULL DEFAULT (JSON_ARRAY())', 'SELECT 1');
PREPARE c1_stmt FROM @c1_sql; EXECUTE c1_stmt; DEALLOCATE PREPARE c1_stmt;
UPDATE apps SET client_type='confidential', token_endpoint_auth_method='client_secret_basic' WHERE COALESCE(secret_hash,'')<>'' AND client_type='public' AND token_endpoint_auth_method='none';
