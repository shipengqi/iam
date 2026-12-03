-- 品牌草稿与已发布配置分离：draft_json/draft_version 仅供管理端读写，
-- 公开端点只认 config_json + published_at + version，草稿对登录页不可见。
ALTER TABLE tenant_brandings
    ADD COLUMN draft_json JSON NOT NULL DEFAULT (JSON_OBJECT()),
    ADD COLUMN draft_version INT NOT NULL DEFAULT 0;
