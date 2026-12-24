DROP INDEX IF EXISTS idx_identities_source_subject;
CREATE UNIQUE INDEX IF NOT EXISTS idx_identities_source_subject
    ON identities (tenant_id, provider, source_namespace, external_id, status);
