-- F2 rollback removes delivery/checkpoint state and the chain index.
DROP TABLE IF EXISTS audit_checkpoints;
DROP TABLE IF EXISTS delivery_records;
DROP TABLE IF EXISTS consumer_receipts;
DROP TABLE IF EXISTS audit_chain_heads;
ALTER TABLE audit_logs DROP INDEX idx_audit_chain;
ALTER TABLE audit_logs DROP COLUMN sequence;
