ALTER TABLE jwks_keys
    DROP INDEX uq_jwks_active,
    DROP COLUMN active_key;
