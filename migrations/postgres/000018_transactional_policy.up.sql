-- Durable facts and committed operation results; no broker dependency in writes.
CREATE TABLE outbox_events (
 id VARCHAR(64) PRIMARY KEY, tenant_id VARCHAR(64) NOT NULL,
 topic VARCHAR(64) NOT NULL, event_json TEXT NOT NULL,
 created_at TIMESTAMPTZ NOT NULL, available_at TIMESTAMPTZ NOT NULL,
 lease_owner VARCHAR(128), lease_until TIMESTAMPTZ, attempts INTEGER NOT NULL DEFAULT 0,
 published_at TIMESTAMPTZ, last_error TEXT
);
CREATE INDEX idx_outbox_pending ON outbox_events (published_at, available_at, lease_until);
CREATE INDEX idx_outbox_tenant ON outbox_events (tenant_id, created_at);
CREATE TABLE operation_records (
 id VARCHAR(64) PRIMARY KEY, tenant_id VARCHAR(64) NOT NULL,
 identity_tenant_id VARCHAR(64) NOT NULL, actor_id VARCHAR(64) NOT NULL,
 action VARCHAR(128) NOT NULL, input_hash VARCHAR(64) NOT NULL, result_json TEXT NOT NULL,
 policy_version BIGINT NOT NULL, created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_operations_tenant ON operation_records (tenant_id, created_at);
