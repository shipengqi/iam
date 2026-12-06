DROP TABLE IF EXISTS role_exclusions;
ALTER TABLE permissions DROP CHECK chk_permissions_effect;
ALTER TABLE permissions DROP COLUMN effect;
