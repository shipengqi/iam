-- 验证码配置拆成两条独立轴：图像 = 常驻门槛，行为 = 风险挑战。
-- 存量 captcha_mode=image 映射为 image=true/behavior=false，=behavior 反之；
-- 未配置的租户按旧的 image 默认值处理，保持迁移前后行为一致。
-- 这是授权相关策略，必须递增 policy_version 让 auth-service 的准入缓存失效。
UPDATE tenants
SET auth_policy = (auth_policy - 'captcha_mode')
      || jsonb_build_object(
           'captcha_image_enabled', COALESCE(auth_policy ->> 'captcha_mode', 'image') = 'image',
           'captcha_behavior_enabled', COALESCE(auth_policy ->> 'captcha_mode', 'image') = 'behavior'),
    login_policy = (login_policy - 'captcha_after')
      || jsonb_build_object(
           'behavior_captcha_after', COALESCE(NULLIF(login_policy ->> 'captcha_after', '')::int, 3)),
    policy_version = policy_version + 1;
