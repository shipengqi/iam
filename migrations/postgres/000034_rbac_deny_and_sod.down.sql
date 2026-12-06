DROP TABLE IF EXISTS role_exclusions;
ALTER TABLE permissions DROP CONSTRAINT IF EXISTS chk_permissions_effect;
ALTER TABLE permissions DROP COLUMN IF EXISTS effect;
