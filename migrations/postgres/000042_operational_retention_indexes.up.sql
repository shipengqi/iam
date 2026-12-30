-- R22: retention sweeps delete terminal operational rows in bounded batches.
-- These indexes keep eligibility scans and the unfinished-delivery guards from
-- degrading into full table scans as outbox/delivery/receipt tables grow.
CREATE INDEX IF NOT EXISTS idx_delivery_event_status ON delivery_records (event_id, status);
CREATE INDEX IF NOT EXISTS idx_delivery_terminal_updated ON delivery_records (status, updated_at);
CREATE INDEX IF NOT EXISTS idx_consumer_receipt_created ON consumer_receipts (created_at);
CREATE INDEX IF NOT EXISTS idx_operations_created ON operation_records (created_at);
