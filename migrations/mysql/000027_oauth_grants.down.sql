DROP INDEX idx_grant_user ON oauth_grants;
DROP INDEX uq_grant_active ON oauth_grants;
DROP TABLE IF EXISTS oauth_grants;
