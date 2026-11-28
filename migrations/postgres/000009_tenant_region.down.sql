DROP INDEX IF EXISTS idx_tenants_region;
ALTER TABLE tenants DROP COLUMN IF EXISTS region;
