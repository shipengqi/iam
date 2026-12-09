-- 验证码配置拆成两条独立轴：图像 = 常驻门槛，行为 = 风险挑战。
-- 存量 captcha_mode=image 映射为 image=true/behavior=false，=behavior 反之；
-- null/缺失/未知脏值一律按旧的 image 默认值处理，保持迁移前后行为一致；
-- 非数字的 threshold 也回落默认 3，避免脏值让整个迁移中止。
-- 与 mysql/000038 的 JSON null 归一语义逐项对齐。
-- 这是授权相关策略，必须递增 policy_version 让 auth-service 的准入缓存失效。
UPDATE tenants
SET auth_policy = (auth_policy - 'captcha_mode')
      || jsonb_build_object(
           'captcha_image_enabled',
           CASE WHEN auth_policy ->> 'captcha_mode' = 'behavior' THEN false ELSE true END,
           'captcha_behavior_enabled',
           COALESCE(auth_policy ->> 'captcha_mode', 'image') = 'behavior'),
    login_policy = (login_policy - 'captcha_after')
      || jsonb_build_object(
           'behavior_captcha_after',
           CASE WHEN login_policy ->> 'captcha_after' ~ '^[0-9]+$'
                THEN (login_policy ->> 'captcha_after')::int ELSE 3 END),
    policy_version = policy_version + 1;
