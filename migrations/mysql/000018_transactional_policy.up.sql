CREATE TABLE outbox_events (
 id VARCHAR(64) PRIMARY KEY, tenant_id VARCHAR(64) NOT NULL,
 topic VARCHAR(64) NOT NULL, event_json LONGTEXT NOT NULL,
 created_at DATETIME(6) NOT NULL, available_at DATETIME(6) NOT NULL,
 lease_owner VARCHAR(128), lease_until DATETIME(6), attempts INT NOT NULL DEFAULT 0,
 published_at DATETIME(6), last_error TEXT,
 INDEX idx_outbox_pending (published_at, available_at, lease_until),
 INDEX idx_outbox_tenant (tenant_id, created_at)
) ENGINE=InnoDB;
CREATE TABLE operation_records (
 id VARCHAR(64) PRIMARY KEY, tenant_id VARCHAR(64) NOT NULL,
 identity_tenant_id VARCHAR(64) NOT NULL, actor_id VARCHAR(64) NOT NULL,
 action VARCHAR(128) NOT NULL, input_hash VARCHAR(64) NOT NULL, result_json LONGTEXT NOT NULL,
 policy_version BIGINT NOT NULL, created_at DATETIME(6) NOT NULL,
 INDEX idx_operations_tenant (tenant_id, created_at)
) ENGINE=InnoDB;
