-- 回滚到互斥的 captcha_mode：行为开启优先映射为 behavior，否则 image。
UPDATE tenants
SET auth_policy = (auth_policy - 'captcha_image_enabled' - 'captcha_behavior_enabled')
      || jsonb_build_object(
           'captcha_mode', CASE WHEN COALESCE(auth_policy ->> 'captcha_behavior_enabled', 'false') = 'true'
                                THEN 'behavior' ELSE 'image' END),
    login_policy = (login_policy - 'behavior_captcha_after')
      || jsonb_build_object(
           'captcha_after', COALESCE(NULLIF(login_policy ->> 'behavior_captcha_after', '')::int, 3)),
    policy_version = policy_version + 1;
