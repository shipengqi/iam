ALTER TABLE identities
    DROP INDEX idx_identities_source_subject,
    DROP COLUMN active_external_id,
    ADD UNIQUE INDEX idx_identities_source_subject (tenant_id, provider, source_namespace, external_id, status);
