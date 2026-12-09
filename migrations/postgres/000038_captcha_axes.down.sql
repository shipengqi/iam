-- 回滚到互斥的 captcha_mode：行为开启优先映射为 behavior，否则 image。
-- 旧 schema 无法表达「两轴独立开关」，both=true 只保留 behavior，是有损回滚；
-- 阈值非数字时回落默认 3，与 mysql/000038 对齐。
UPDATE tenants
SET auth_policy = (auth_policy - 'captcha_image_enabled' - 'captcha_behavior_enabled')
      || jsonb_build_object(
           'captcha_mode', CASE WHEN COALESCE(auth_policy ->> 'captcha_behavior_enabled', 'false') = 'true'
                                THEN 'behavior' ELSE 'image' END),
    login_policy = (login_policy - 'behavior_captcha_after')
      || jsonb_build_object(
           'captcha_after',
           CASE WHEN login_policy ->> 'behavior_captcha_after' ~ '^[0-9]+$'
                THEN (login_policy ->> 'behavior_captcha_after')::int ELSE 3 END),
    policy_version = policy_version + 1;
