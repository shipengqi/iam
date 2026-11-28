-- SCIM 2.0 Core 属性落到 users 表（profileUrl 复用已有 avatar_url）。
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS title              VARCHAR(255) NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS user_type          VARCHAR(64)  NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS preferred_language VARCHAR(35)  NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS locale             VARCHAR(35)  NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS timezone           VARCHAR(64)  NOT NULL DEFAULT '';

-- SCIM Token 可绑定用户主体，用于 /scim/v2/Me；用户删除后退化为无主体。
ALTER TABLE scim_tokens
    ADD COLUMN IF NOT EXISTS user_id VARCHAR(36) NULL REFERENCES users(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_scim_token_user ON scim_tokens(user_id);
