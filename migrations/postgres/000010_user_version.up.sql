-- users 行版本：管理员写路径用 CAS 乐观锁消除同列并发后写覆盖。
-- 存量行从 1 起；新行由 domain.User 的 gorm default:1 写入。
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS version BIGINT NOT NULL DEFAULT 1;
