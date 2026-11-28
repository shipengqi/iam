-- SCIM 2.0 Core 属性落到 users 表（profileUrl 复用已有 avatar_url）。
ALTER TABLE users
    ADD COLUMN title              VARCHAR(255) NOT NULL DEFAULT '',
    ADD COLUMN user_type          VARCHAR(64)  NOT NULL DEFAULT '',
    ADD COLUMN preferred_language VARCHAR(35)  NOT NULL DEFAULT '',
    ADD COLUMN locale             VARCHAR(35)  NOT NULL DEFAULT '',
    ADD COLUMN timezone           VARCHAR(64)  NOT NULL DEFAULT '';

-- SCIM Token 可绑定用户主体，用于 /scim/v2/Me；用户删除后退化为无主体。
ALTER TABLE scim_tokens
    ADD COLUMN user_id VARCHAR(36) NULL,
    ADD KEY idx_scim_token_user (user_id),
    ADD CONSTRAINT fk_scim_token_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL;
