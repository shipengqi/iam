-- F2: authoritative consumer receipts, linear audit chains, independent
-- delivery records and exportable signed checkpoints.
-- Conditional DDL lets a partially applied migration be recovered safely.
SET @has_sequence := (
    SELECT COUNT(*) FROM information_schema.columns
    WHERE table_schema = DATABASE() AND table_name = 'audit_logs' AND column_name = 'sequence'
);
SET @ddl := IF(@has_sequence = 0,
    'ALTER TABLE audit_logs ADD COLUMN sequence BIGINT NOT NULL DEFAULT 0', 'SELECT 1');
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;

UPDATE audit_logs a
JOIN (
    SELECT id, ROW_NUMBER() OVER (PARTITION BY tenant_id ORDER BY id) AS rn
    FROM audit_logs
) r ON a.id = r.id
SET a.sequence = r.rn;

SET @has_chain_index := (
    SELECT COUNT(*) FROM information_schema.statistics
    WHERE table_schema = DATABASE() AND table_name = 'audit_logs' AND index_name = 'idx_audit_chain'
);
SET @ddl := IF(@has_chain_index = 0,
    'CREATE UNIQUE INDEX idx_audit_chain ON audit_logs (tenant_id, sequence)', 'SELECT 1');
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;

CREATE TABLE IF NOT EXISTS audit_chain_heads (
    tenant_id VARCHAR(64) NOT NULL PRIMARY KEY,
    sequence BIGINT NOT NULL DEFAULT 0,
    head_hash VARCHAR(64) NOT NULL DEFAULT '',
    updated_at DATETIME(6) NOT NULL
) ENGINE=InnoDB;

INSERT INTO audit_chain_heads (tenant_id, sequence, head_hash, updated_at)
SELECT a.tenant_id, a.sequence, a.hash, NOW(6)
FROM audit_logs a
JOIN (
    SELECT tenant_id, MAX(sequence) AS max_sequence
    FROM audit_logs
    GROUP BY tenant_id
) m ON m.tenant_id = a.tenant_id AND m.max_sequence = a.sequence
-- A partially applied re-run must never advance a head that a committed
-- transaction already moved (ADR-0011: event + head in one transaction).
-- Keep the same preserve-existing policy as PostgreSQL's ON CONFLICT DO NOTHING.
-- Qualify the target column: both sides of the JOIN expose tenant_id, and an
-- unqualified assignment fails with ERROR 1052 on MySQL 8.4.
ON DUPLICATE KEY UPDATE sequence = audit_chain_heads.sequence;

CREATE TABLE IF NOT EXISTS consumer_receipts (
    event_id VARCHAR(64) NOT NULL PRIMARY KEY,
    tenant_id VARCHAR(64) NOT NULL,
    topic VARCHAR(64) NOT NULL,
    event_type VARCHAR(64) NOT NULL,
    payload_hash VARCHAR(64) NOT NULL,
    status VARCHAR(20) NOT NULL,
    last_error LONGTEXT,
    created_at DATETIME(6) NOT NULL,
    completed_at DATETIME(6),
    INDEX idx_consumer_receipt_tenant (tenant_id, created_at)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS delivery_records (
    id VARCHAR(64) NOT NULL PRIMARY KEY,
    tenant_id VARCHAR(64) NOT NULL,
    event_id VARCHAR(64) NOT NULL,
    kind VARCHAR(24) NOT NULL,
    target_key VARCHAR(64) NOT NULL,
    target VARCHAR(255) NOT NULL DEFAULT '',
    status VARCHAR(20) NOT NULL,
    attempts INT NOT NULL DEFAULT 0,
    next_attempt_at DATETIME(6) NOT NULL,
    last_error LONGTEXT,
    created_at DATETIME(6) NOT NULL,
    updated_at DATETIME(6) NOT NULL,
    UNIQUE INDEX idx_delivery_target (tenant_id, event_id, kind, target_key),
    INDEX idx_delivery_due (status, next_attempt_at)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS audit_checkpoints (
    id VARCHAR(64) NOT NULL PRIMARY KEY,
    tenant_id VARCHAR(64) NOT NULL,
    sequence BIGINT NOT NULL,
    head_hash VARCHAR(64) NOT NULL,
    signature VARCHAR(128) NOT NULL,
    created_at DATETIME(6) NOT NULL,
    UNIQUE INDEX idx_audit_checkpoint (tenant_id, sequence),
    INDEX idx_audit_checkpoint_tenant (tenant_id, created_at)
) ENGINE=InnoDB;
