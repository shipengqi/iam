-- 回滚到互斥的 captcha_mode：行为开启优先映射为 behavior，否则 image。
UPDATE tenants
SET auth_policy = JSON_SET(
        JSON_REMOVE(auth_policy, '$.captcha_image_enabled', '$.captcha_behavior_enabled'),
        '$.captcha_mode',
        IF(COALESCE(JSON_UNQUOTE(JSON_EXTRACT(auth_policy, '$.captcha_behavior_enabled')), 'false') = 'true',
           'behavior', 'image')),
    login_policy = JSON_SET(
        JSON_REMOVE(login_policy, '$.behavior_captcha_after'),
        '$.captcha_after',
        COALESCE(JSON_EXTRACT(login_policy, '$.behavior_captcha_after'), 3)),
    policy_version = policy_version + 1;
