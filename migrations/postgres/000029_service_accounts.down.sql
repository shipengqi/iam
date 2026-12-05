ALTER TABLE role_bindings ADD CONSTRAINT role_bindings_user_id_fkey
    FOREIGN KEY (user_id) REFERENCES users(id);
DROP INDEX IF EXISTS uq_apps_service_account;
ALTER TABLE apps DROP COLUMN IF EXISTS service_account_id;
