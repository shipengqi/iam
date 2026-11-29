-- MySQL 对齐 PG 000015：空字符串不是有效唯一标识（IdP JIT 开户常缺手机号/邮箱）。
-- 000014 的生成列在 deleted_at 非空时返回 NULL；这里再让空字符串也返回 NULL，
-- 使多个无手机号/邮箱的用户可共存。MySQL 唯一索引不约束多行 NULL。
-- 生成列表达式不能 MODIFY，需连同依赖的唯一索引一起 DROP 再重建。

ALTER TABLE users
    DROP INDEX uq_users_phone_active,
    DROP INDEX uq_users_email_active,
    DROP INDEX uq_users_username_active,
    DROP COLUMN phone_active,
    DROP COLUMN email_active,
    DROP COLUMN username_active;

ALTER TABLE users
    ADD COLUMN phone_active VARCHAR(32) GENERATED ALWAYS AS (
        IF(deleted_at IS NULL AND phone IS NOT NULL AND phone <> '', phone, NULL)) STORED,
    ADD COLUMN email_active VARCHAR(255) GENERATED ALWAYS AS (
        IF(deleted_at IS NULL AND email IS NOT NULL AND email <> '', email, NULL)) STORED,
    ADD COLUMN username_active VARCHAR(64) GENERATED ALWAYS AS (
        IF(deleted_at IS NULL AND username IS NOT NULL AND username <> '', username, NULL)) STORED,
    ADD UNIQUE KEY uq_users_phone_active (tenant_id, phone_active),
    ADD UNIQUE KEY uq_users_email_active (tenant_id, email_active),
    ADD UNIQUE KEY uq_users_username_active (tenant_id, username_active);
