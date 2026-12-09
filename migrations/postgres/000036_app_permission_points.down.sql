DROP TABLE IF EXISTS app_permission_points;
ALTER TABLE apps DROP CONSTRAINT IF EXISTS uk_apps_tenant_id;
