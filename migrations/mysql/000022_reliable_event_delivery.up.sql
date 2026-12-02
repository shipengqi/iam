CREATE TABLE outbox_dead_letters (
 id VARCHAR(64) PRIMARY KEY, tenant_id VARCHAR(64) NOT NULL,
 topic VARCHAR(64) NOT NULL, event_json LONGTEXT NOT NULL,
 attempts INT NOT NULL, last_error TEXT NOT NULL,
 created_at DATETIME(6) NOT NULL, dead_lettered_at DATETIME(6) NOT NULL,
 INDEX idx_outbox_dead_letter_tenant (tenant_id, dead_lettered_at)
) ENGINE=InnoDB;
