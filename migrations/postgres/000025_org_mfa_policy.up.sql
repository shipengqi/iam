-- 组织级 MFA 加强要求：精确组织生效，不沿 ParentID/Path 继承。
-- 空 JSON 表示未配置，auth-service 按默认基线（不加强）解析。
ALTER TABLE orgs
    ADD COLUMN IF NOT EXISTS mfa_policy JSONB NOT NULL DEFAULT '{}'::jsonb;
