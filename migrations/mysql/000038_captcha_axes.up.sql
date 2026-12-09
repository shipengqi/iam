-- 验证码配置拆成两条独立轴：图像 = 常驻门槛，行为 = 风险挑战。
-- 存量 captcha_mode=image 映射为 image=true/behavior=false，=behavior 反之；
-- null/缺失/未知脏值一律按旧的 image 默认值处理，保持迁移前后行为一致；
-- 非数字的 threshold 也回落默认 3，避免脏值写入后租户策略不可读。
-- JSON_UNQUOTE(JSON null) 返回字符串 'null'，必须显式归一为 image，
-- 与 postgres/000038 的 ->>(返回 SQL NULL) 语义逐项对齐。
-- 这是授权相关策略，必须递增 policy_version 让 auth-service 的准入缓存失效。
UPDATE tenants
SET auth_policy = JSON_SET(
        JSON_REMOVE(auth_policy, '$.captcha_mode'),
        '$.captcha_image_enabled',
        IF(JSON_UNQUOTE(JSON_EXTRACT(auth_policy, '$.captcha_mode')) = 'behavior',
           CAST('false' AS JSON), CAST('true' AS JSON)),
        '$.captcha_behavior_enabled',
        IF(JSON_UNQUOTE(JSON_EXTRACT(auth_policy, '$.captcha_mode')) = 'behavior',
           CAST('true' AS JSON), CAST('false' AS JSON))),
    login_policy = JSON_SET(
        JSON_REMOVE(login_policy, '$.captcha_after'),
        '$.behavior_captcha_after',
        IF(JSON_EXTRACT(login_policy, '$.captcha_after') REGEXP '^[0-9]+$',
           CAST(JSON_UNQUOTE(JSON_EXTRACT(login_policy, '$.captcha_after')) AS UNSIGNED), 3)),
    policy_version = policy_version + 1;
