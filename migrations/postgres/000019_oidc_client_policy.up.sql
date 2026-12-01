ALTER TABLE apps ADD COLUMN IF NOT EXISTS client_type VARCHAR(20) NOT NULL DEFAULT 'public';
ALTER TABLE apps ADD COLUMN IF NOT EXISTS token_endpoint_auth_method VARCHAR(32) NOT NULL DEFAULT 'none';
ALTER TABLE apps ADD COLUMN IF NOT EXISTS scopes JSONB NOT NULL DEFAULT '["openid","profile"]';
ALTER TABLE apps ADD COLUMN IF NOT EXISTS resource_audiences JSONB NOT NULL DEFAULT '["iam-userinfo"]';
ALTER TABLE apps ADD COLUMN IF NOT EXISTS post_logout_redirect_uris JSONB NOT NULL DEFAULT '[]';
-- A secret implies confidential authentication, never management authority.
UPDATE apps SET client_type = 'confidential', token_endpoint_auth_method = 'client_secret_basic'
WHERE COALESCE(secret_hash, '') <> '' AND client_type = 'public' AND token_endpoint_auth_method = 'none';
