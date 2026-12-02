-- F2: authoritative consumer receipts, linear audit chains, independent
-- delivery records and exportable signed checkpoints.
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS sequence BIGINT NOT NULL DEFAULT 0;

-- Existing rows are numbered by insertion order within each tenant so the
-- verification pass can walk the historical chain from sequence 1.
UPDATE audit_logs a
SET sequence = r.rn
FROM (
    SELECT id, row_number() OVER (PARTITION BY tenant_id ORDER BY id) AS rn
    FROM audit_logs
) r
WHERE a.id = r.id;

CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_chain ON audit_logs (tenant_id, sequence);

CREATE TABLE IF NOT EXISTS audit_chain_heads (
    tenant_id VARCHAR(64) PRIMARY KEY,
    sequence BIGINT NOT NULL DEFAULT 0,
    head_hash VARCHAR(64) NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL
);

INSERT INTO audit_chain_heads (tenant_id, sequence, head_hash, updated_at)
SELECT a.tenant_id, a.sequence, a.hash, now()
FROM audit_logs a
WHERE a.sequence = (
    SELECT MAX(b.sequence) FROM audit_logs b WHERE b.tenant_id = a.tenant_id
)
ON CONFLICT (tenant_id) DO NOTHING;

CREATE TABLE IF NOT EXISTS consumer_receipts (
    event_id VARCHAR(64) PRIMARY KEY,
    tenant_id VARCHAR(64) NOT NULL,
    topic VARCHAR(64) NOT NULL,
    event_type VARCHAR(64) NOT NULL,
    payload_hash VARCHAR(64) NOT NULL,
    status VARCHAR(20) NOT NULL,
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    completed_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_consumer_receipt_tenant ON consumer_receipts (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS delivery_records (
    id VARCHAR(64) PRIMARY KEY,
    tenant_id VARCHAR(64) NOT NULL,
    event_id VARCHAR(64) NOT NULL,
    kind VARCHAR(24) NOT NULL,
    target_key VARCHAR(64) NOT NULL,
    target VARCHAR(255) NOT NULL DEFAULT '',
    status VARCHAR(20) NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL,
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_delivery_target ON delivery_records (tenant_id, event_id, kind, target_key);
CREATE INDEX IF NOT EXISTS idx_delivery_due ON delivery_records (status, next_attempt_at);

CREATE TABLE IF NOT EXISTS audit_checkpoints (
    id VARCHAR(64) PRIMARY KEY,
    tenant_id VARCHAR(64) NOT NULL,
    sequence BIGINT NOT NULL,
    head_hash VARCHAR(64) NOT NULL,
    signature VARCHAR(128) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_checkpoint ON audit_checkpoints (tenant_id, sequence);
CREATE INDEX IF NOT EXISTS idx_audit_checkpoint_tenant ON audit_checkpoints (tenant_id, created_at);
