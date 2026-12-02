-- Queued logout tokens live in Redis and are not removed by this schema rollback.
SET @e2_sql = IF((SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'apps' AND column_name = 'back_channel_logout_session_required') > 0, 'ALTER TABLE apps DROP COLUMN back_channel_logout_session_required', 'SELECT 1');
PREPARE e2_stmt FROM @e2_sql; EXECUTE e2_stmt; DEALLOCATE PREPARE e2_stmt;
SET @e2_sql = IF((SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'apps' AND column_name = 'back_channel_logout_uri') > 0, 'ALTER TABLE apps DROP COLUMN back_channel_logout_uri', 'SELECT 1');
PREPARE e2_stmt FROM @e2_sql; EXECUTE e2_stmt; DEALLOCATE PREPARE e2_stmt;
