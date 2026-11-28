ALTER TABLE scim_tokens DROP FOREIGN KEY fk_scim_token_user;
ALTER TABLE scim_tokens DROP KEY idx_scim_token_user;
ALTER TABLE scim_tokens DROP COLUMN user_id;
ALTER TABLE users DROP COLUMN timezone;
ALTER TABLE users DROP COLUMN locale;
ALTER TABLE users DROP COLUMN preferred_language;
ALTER TABLE users DROP COLUMN user_type;
ALTER TABLE users DROP COLUMN title;
