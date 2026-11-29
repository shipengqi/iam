-- 回滚：恢复 000014 的生成列（空字符串重新参与唯一约束）。
ALTER TABLE users
    DROP INDEX uq_users_phone_active,
    DROP INDEX uq_users_email_active,
    DROP INDEX uq_users_username_active,
    DROP COLUMN phone_active,
    DROP COLUMN email_active,
    DROP COLUMN username_active;

ALTER TABLE users
    ADD COLUMN phone_active VARCHAR(32) GENERATED ALWAYS AS (IF(deleted_at IS NULL, phone, NULL)) STORED,
    ADD COLUMN email_active VARCHAR(255) GENERATED ALWAYS AS (IF(deleted_at IS NULL, email, NULL)) STORED,
    ADD COLUMN username_active VARCHAR(64) GENERATED ALWAYS AS (IF(deleted_at IS NULL, username, NULL)) STORED,
    ADD UNIQUE KEY uq_users_phone_active (tenant_id, phone_active),
    ADD UNIQUE KEY uq_users_email_active (tenant_id, email_active),
    ADD UNIQUE KEY uq_users_username_active (tenant_id, username_active);
