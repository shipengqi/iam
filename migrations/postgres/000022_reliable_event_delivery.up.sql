-- F1: observable dead-letter store for outbox events whose bounded retries are exhausted.
CREATE TABLE outbox_dead_letters (
 id VARCHAR(64) PRIMARY KEY, tenant_id VARCHAR(64) NOT NULL,
 topic VARCHAR(64) NOT NULL, event_json TEXT NOT NULL,
 attempts INTEGER NOT NULL, last_error TEXT NOT NULL,
 created_at TIMESTAMPTZ NOT NULL, dead_lettered_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_outbox_dead_letter_tenant ON outbox_dead_letters (tenant_id, dead_lettered_at);
