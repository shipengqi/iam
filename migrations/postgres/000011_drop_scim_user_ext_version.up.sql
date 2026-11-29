-- SCIM 用户 ETag 统一使用 users.version；scim_user_ext 只保留 external_id 等扩展属性。
-- 合并前：admin UI 改用户只递增 users.version，SCIM 客户端的 If-Match 仍基于
-- scim_user_ext.version，可能用陈旧视图覆盖新数据。
ALTER TABLE scim_user_ext DROP COLUMN IF EXISTS version;
