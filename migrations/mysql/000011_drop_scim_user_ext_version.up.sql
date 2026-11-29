-- SCIM 用户 ETag 统一使用 users.version；scim_user_ext 只保留 external_id 等扩展属性。
ALTER TABLE scim_user_ext DROP COLUMN version;
