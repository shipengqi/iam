-- F2 rollback removes delivery/checkpoint state and the chain index.
-- Conditional DDL allows a partially applied up migration to be rolled back.
DROP TABLE IF EXISTS audit_checkpoints;
DROP TABLE IF EXISTS delivery_records;
DROP TABLE IF EXISTS consumer_receipts;
DROP TABLE IF EXISTS audit_chain_heads;

SET @has_chain_index := (
    SELECT COUNT(*) FROM information_schema.statistics
    WHERE table_schema = DATABASE() AND table_name = 'audit_logs' AND index_name = 'idx_audit_chain'
);
SET @ddl := IF(@has_chain_index > 0,
    'DROP INDEX idx_audit_chain ON audit_logs', 'SELECT 1');
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @has_sequence := (
    SELECT COUNT(*) FROM information_schema.columns
    WHERE table_schema = DATABASE() AND table_name = 'audit_logs' AND column_name = 'sequence'
);
SET @ddl := IF(@has_sequence > 0,
    'ALTER TABLE audit_logs DROP COLUMN sequence', 'SELECT 1');
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;
