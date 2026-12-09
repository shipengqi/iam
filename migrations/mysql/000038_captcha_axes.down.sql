-- 回滚到互斥的 captcha_mode：行为开启优先映射为 behavior，否则 image。
-- 旧 schema 无法表达「两轴独立开关」，both=true 只保留 behavior，是有损回滚；
-- 阈值非数字时回落默认 3，与 postgres/000038 对齐。
UPDATE tenants
SET auth_policy = JSON_SET(
        JSON_REMOVE(auth_policy, '$.captcha_image_enabled', '$.captcha_behavior_enabled'),
        '$.captcha_mode',
        IF(JSON_UNQUOTE(JSON_EXTRACT(auth_policy, '$.captcha_behavior_enabled')) = 'true',
           'behavior', 'image')),
    login_policy = JSON_SET(
        JSON_REMOVE(login_policy, '$.behavior_captcha_after'),
        '$.captcha_after',
        IF(JSON_EXTRACT(login_policy, '$.behavior_captcha_after') REGEXP '^[0-9]+$',
           CAST(JSON_UNQUOTE(JSON_EXTRACT(login_policy, '$.behavior_captcha_after')) AS UNSIGNED), 3)),
    policy_version = policy_version + 1;
