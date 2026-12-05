DROP INDEX IF EXISTS idx_jwks_tenant;
DROP INDEX IF EXISTS uq_jwks_tenant_active;
ALTER TABLE jwks_keys DROP COLUMN IF EXISTS tenant_id;
CREATE UNIQUE INDEX IF NOT EXISTS uq_jwks_active ON jwks_keys (status) WHERE status = 'active';
