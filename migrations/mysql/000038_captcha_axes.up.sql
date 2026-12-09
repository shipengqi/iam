-- 验证码配置拆成两条独立轴：图像 = 常驻门槛，行为 = 风险挑战。
-- 存量 captcha_mode=image 映射为 image=true/behavior=false，=behavior 反之；
-- 未配置的租户按旧的 image 默认值处理，保持迁移前后行为一致。
-- 这是授权相关策略，必须递增 policy_version 让 auth-service 的准入缓存失效。
UPDATE tenants
SET auth_policy = JSON_SET(
        JSON_REMOVE(auth_policy, '$.captcha_mode'),
        '$.captcha_image_enabled',
        IF(COALESCE(JSON_UNQUOTE(JSON_EXTRACT(auth_policy, '$.captcha_mode')), 'image') = 'image',
           CAST('true' AS JSON), CAST('false' AS JSON)),
        '$.captcha_behavior_enabled',
        IF(COALESCE(JSON_UNQUOTE(JSON_EXTRACT(auth_policy, '$.captcha_mode')), 'image') = 'behavior',
           CAST('true' AS JSON), CAST('false' AS JSON))),
    login_policy = JSON_SET(
        JSON_REMOVE(login_policy, '$.captcha_after'),
        '$.behavior_captcha_after',
        COALESCE(JSON_EXTRACT(login_policy, '$.captcha_after'), 3)),
    policy_version = policy_version + 1;
