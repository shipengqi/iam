-- F2 rollback removes delivery/checkpoint state and the chain index.
-- AuditLog rows and their event IDs are never deleted by a schema rollback.
DROP INDEX IF EXISTS idx_audit_checkpoint_tenant;
DROP INDEX IF EXISTS idx_audit_checkpoint;
DROP TABLE IF EXISTS audit_checkpoints;
DROP INDEX IF EXISTS idx_delivery_due;
DROP INDEX IF EXISTS idx_delivery_target;
DROP TABLE IF EXISTS delivery_records;
DROP INDEX IF EXISTS idx_consumer_receipt_tenant;
DROP TABLE IF EXISTS consumer_receipts;
DROP TABLE IF EXISTS audit_chain_heads;
DROP INDEX IF EXISTS idx_audit_chain;
ALTER TABLE audit_logs DROP COLUMN IF EXISTS sequence;
