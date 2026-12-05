DROP INDEX idx_jwks_tenant ON jwks_keys;
DROP INDEX uq_jwks_tenant_active ON jwks_keys;
ALTER TABLE jwks_keys DROP COLUMN active_slot, DROP COLUMN tenant_id;
