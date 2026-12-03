ALTER TABLE tenant_brandings
    DROP COLUMN IF EXISTS draft_version,
    DROP COLUMN IF EXISTS draft_json;
