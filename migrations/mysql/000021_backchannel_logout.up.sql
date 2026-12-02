-- MySQL DDL commits independently; guard every column for recovery/re-execution.
SET @e2_sql = IF((SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'apps' AND column_name = 'back_channel_logout_uri') = 0, 'ALTER TABLE apps ADD COLUMN back_channel_logout_uri VARCHAR(2048) NOT NULL DEFAULT ''''', 'SELECT 1');
PREPARE e2_stmt FROM @e2_sql; EXECUTE e2_stmt; DEALLOCATE PREPARE e2_stmt;
SET @e2_sql = IF((SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'apps' AND column_name = 'back_channel_logout_session_required') = 0, 'ALTER TABLE apps ADD COLUMN back_channel_logout_session_required TINYINT(1) NOT NULL DEFAULT 0', 'SELECT 1');
PREPARE e2_stmt FROM @e2_sql; EXECUTE e2_stmt; DEALLOCATE PREPARE e2_stmt;
