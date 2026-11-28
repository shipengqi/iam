DROP INDEX IF EXISTS idx_scim_token_user;
ALTER TABLE scim_tokens DROP COLUMN IF EXISTS user_id;
ALTER TABLE users
    DROP COLUMN IF EXISTS timezone,
    DROP COLUMN IF EXISTS locale,
    DROP COLUMN IF EXISTS preferred_language,
    DROP COLUMN IF EXISTS user_type,
    DROP COLUMN IF EXISTS title;
