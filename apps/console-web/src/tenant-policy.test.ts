// 策略深模块的接口级测试：调用方只看到 load / save，
// wire 映射、全量配置保留、区间校验、布尔归一与失败基准都在模块内。

import assert from "node:assert/strict";
import { test } from "node:test";
import { policyDraftOf, policyConfigOf, previewCustomClaims, validate } from "./tenant-policy.ts";
import { tenantConfigFixture } from "./test-fixtures/data.ts";
import type { TenantConfig } from "./tenant-config.ts";
import type { PolicyDraft } from "./tenant-policy.ts";

// Exercise pure policy rules through the same single-entity draft interface as the page.
import { createDraftCollection } from "./draft-collection.ts";
function createPolicyHarness(port: { load(): Promise<TenantConfig>; save(config: TenantConfig): Promise<TenantConfig> }) {
  let failure: unknown;
  const module = createDraftCollection<PolicyDraft, TenantConfig>({
    collection: "policies", load: port.load, project: policyDraftOf,
    patch: (_draft, next) => next as PolicyDraft, validate,
    write: async (draft, server) => {
      try {
        const value = await port.save(policyConfigOf(server, draft));
        return { ok: true, code: "OK", message: "", value, credential: null };
      } catch (reason) { failure = reason; throw reason; }
    },
  });
  return {
    async load() { await module.load(); return module.snapshot().draft!; },
    async save(draft: PolicyDraft) {
      failure = undefined;
      module.update(draft);
      if (!await module.save()) throw failure ?? new Error(module.snapshot().error ?? "save refused");
      return module.snapshot().draft!;
    },
  };
}

test("FE-23: clearing advanced JSON clears old server maps", async () => {
  const base = tenantConfigFixture();
  const editor = createPolicyHarness({
    load: async () => ({ ...base, auth: { ...base.auth, features: { old: true }, custom_claims: { old: "value" } } }),
    save: async (config) => {
      assert.deepEqual(config.auth.features, {});
      assert.deepEqual(config.auth.custom_claims, {});
      return config;
    },
  });
  const draft = await editor.load();
  await editor.save({ ...draft, advanced: { featuresJSON: "", customClaimsJSON: "  " } });
});

async function expectRejection(run: () => Promise<unknown>, expected: RegExp): Promise<void> {
  let rejected: unknown;
  try {
    await run();
  } catch (error) {
    rejected = error;
  }
  assert.ok(rejected, "expected rejection");
  const message = rejected instanceof Error ? rejected.message : String(rejected);
  assert.ok(expected.test(message), `unexpected rejection: ${message}`);
}

test("load 投影三段草稿；save 写回全部可编辑字段并保留未知字段", async () => {
  const original: TenantConfig = {
    ...tenantConfigFixture(),
    // 未建模的字段必须原样回传，不能被页面编辑冲掉。
    auth: { ...tenantConfigFixture().auth, features: { passkey: true }, custom_claims: { tier: "gold" }, password_grant: false },
  };
  const saved: TenantConfig[] = [];
  const returned: TenantConfig = {
    ...original,
    auth: { ...original.auth, captcha_image_enabled: true, captcha_behavior_enabled: false, require_mfa: true },
    password: { ...original.password, min_length: 10, require_symbol: false },
  };
  const editor = createPolicyHarness({
    load: async () => original,
    save: async (config) => {
      saved.push(config);
      return returned;
    },
  });

  const draft = await editor.load();
  assert.deepEqual(draft, {
    password: {
      minLength: 8, maxLength: 128,
      requireUpper: true, requireLower: true, requireDigit: true,
      requireSymbol: true, checkLeaked: true, historyCount: 5, resetTokenTtlMinutes: 15,
    },
    auth: {
      captchaImageEnabled: false, captchaBehaviorEnabled: true,
      captchaBehaviorType: "click", captchaImageDifficulty: "low",
      captchaTtlSeconds: 300, requireMfa: false, requireVerifiedEmail: true,
      consentRequired: false, requirePar: true,
      ssoEnabled: true, ssoSessionTtl: 43200, allowRegister: true,
      allowedMfaMethods: ["totp", "webauthn"],
      token: { accessTtlSeconds: 900, refreshTtlSeconds: 604800 },
    },
    login: {
      behaviorCaptchaAfter: 3, maxFailures: 5, lockMinutes: 15, backoffFactor: 2,
      mfaChallengeTtlSeconds: 300, mfaChallengeMaxAttempts: 5,
      maxSessions: 0, idleTimeoutMinutes: 0, absoluteTimeoutMinutes: 0,
    },
    advanced: {
      featuresJSON: JSON.stringify({ passkey: true }, null, 2),
      customClaimsJSON: JSON.stringify({ tier: "gold" }, null, 2),
    },
  });

  const next: PolicyDraft = {
    password: { ...draft.password, minLength: 10, requireSymbol: false, historyCount: 8, resetTokenTtlMinutes: 30 },
    auth: { ...draft.auth, captchaImageEnabled: true, captchaBehaviorEnabled: false, requireMfa: true, consentRequired: true, requirePar: false, ssoEnabled: false, allowRegister: false },
    login: { ...draft.login, behaviorCaptchaAfter: 5, maxFailures: 8, lockMinutes: 20, backoffFactor: 3, mfaChallengeTtlSeconds: 600, mfaChallengeMaxAttempts: 3, maxSessions: 5, idleTimeoutMinutes: 60, absoluteTimeoutMinutes: 720 },
    advanced: draft.advanced,
  };
  const confirmed = await editor.save(next);

  assert.equal(saved.length, 1);
  assert.deepEqual(saved[0].auth, {
    sso_enabled: false, sso_session_ttl: 43200, allow_register: false,
    captcha_image_enabled: true, captcha_behavior_enabled: false,
    captcha_behavior_type: "click", captcha_image_difficulty: "low",
    captcha_ttl_seconds: 300, require_mfa: true, require_verified_email: true,
    consent_required: true, require_pushed_authorization_requests: false,
    allowed_mfa_methods: ["totp", "webauthn"],
    features: { passkey: true }, custom_claims: { tier: "gold" }, password_grant: false,
    token: { access_ttl_seconds: 900, refresh_ttl_seconds: 604800 },
  });
  assert.deepEqual(saved[0].login, {
    behavior_captcha_after: 5, max_failures: 8, lock_minutes: 20, backoff_factor: 3,
    mfa_challenge_ttl_seconds: 600, mfa_challenge_max_attempts: 3,
    max_sessions: 5, idle_timeout_minutes: 60, absolute_timeout_minutes: 720,
  });
  assert.equal(saved[0].password.history_count, 8);
  assert.equal(saved[0].password.reset_token_ttl_minutes, 30);
  assert.deepEqual(confirmed, {
    password: {
      minLength: 10, maxLength: 128,
      requireUpper: true, requireLower: true, requireDigit: true,
      requireSymbol: false, checkLeaked: true, historyCount: 5, resetTokenTtlMinutes: 15,
    },
    auth: {
      captchaImageEnabled: true, captchaBehaviorEnabled: false,
      captchaBehaviorType: "click", captchaImageDifficulty: "low",
      captchaTtlSeconds: 300, requireMfa: true, requireVerifiedEmail: true,
      consentRequired: false, requirePar: true,
      ssoEnabled: true, ssoSessionTtl: 43200, allowRegister: true,
      allowedMfaMethods: ["totp", "webauthn"],
      token: { accessTtlSeconds: 900, refreshTtlSeconds: 604800 },
    },
    login: {
      behaviorCaptchaAfter: 3, maxFailures: 5, lockMinutes: 15, backoffFactor: 2,
      mfaChallengeTtlSeconds: 300, mfaChallengeMaxAttempts: 5,
      maxSessions: 0, idleTimeoutMinutes: 0, absoluteTimeoutMinutes: 0,
    },
    advanced: {
      featuresJSON: JSON.stringify({ passkey: true }, null, 2),
      customClaimsJSON: JSON.stringify({ tier: "gold" }, null, 2),
    },
  });
});

test("非法草稿在写请求之前被拒绝", async () => {
  const original = tenantConfigFixture();
  let saveCalls = 0;
  const editor = createPolicyHarness({
    load: async () => original,
    save: async () => { saveCalls++; return original; },
  });
  const base = await editor.load();
  const passwordDrafts: Array<[Partial<PolicyDraft["password"]>, RegExp]> = [
    [{ minLength: 3 }, /最小长度/],
    [{ minLength: 1.5 }, /最小长度/],
    [{ maxLength: 257 }, /最大长度需为/],
    [{ minLength: 20, maxLength: 10 }, /不能小于最小长度/],
    [{ resetTokenTtlMinutes: 4 }, /重置令牌有效期/],
    [{ resetTokenTtlMinutes: 1441 }, /重置令牌有效期/],
  ];
  for (const [patch, expected] of passwordDrafts) {
    await expectRejection(
      () => editor.save({ ...base, password: { ...base.password, ...patch } }),
      expected,
    );
  }

  const loginDrafts: Array<[Partial<PolicyDraft["login"]>, RegExp]> = [
    [{ behaviorCaptchaAfter: -1 }, /失败次数阈值/],
    [{ behaviorCaptchaAfter: 21 }, /失败次数阈值/],
    [{ maxFailures: 0 }, /锁定阈值/],
    [{ maxFailures: 51 }, /锁定阈值/],
    [{ lockMinutes: 0 }, /锁定时长/],
    [{ lockMinutes: 1441 }, /锁定时长/],
    [{ backoffFactor: 0 }, /递增倍数/],
    [{ backoffFactor: 11 }, /递增倍数/],
    [{ backoffFactor: 2.5 }, /递增倍数/],
    [{ mfaChallengeTtlSeconds: 59 }, /MFA 挑战有效期/],
    [{ mfaChallengeTtlSeconds: 1801 }, /MFA 挑战有效期/],
    [{ mfaChallengeMaxAttempts: 0 }, /MFA 最大失败次数/],
    [{ mfaChallengeMaxAttempts: 11 }, /MFA 最大失败次数/],
  ];
  for (const [patch, expected] of loginDrafts) {
    await expectRejection(
      () => editor.save({ ...base, login: { ...base.login, ...patch } }),
      expected,
    );
  }

  await expectRejection(
    () => editor.save({ ...base, auth: { ...base.auth, ssoSessionTtl: 299 } }),
    /SSO 会话时长/,
  );
  assert.equal(saveCalls, 0);
});

// 凭据寿命的区间与关系约束必须在写请求之前拦住：
// 服务端 domain.TokenPolicy.Validate 是权威，这里只验证前端不会白跑一趟。
test("凭据寿命草稿在写请求之前被拒绝", async () => {
  let saveCalls = 0;
  const editor = createPolicyHarness({
    load: async () => tenantConfigFixture(),
    save: async () => { saveCalls++; return tenantConfigFixture(); },
  });
  const base = await editor.load();
  const cases: Array<[Partial<PolicyDraft["auth"]["token"]>, RegExp]> = [
    [{ accessTtlSeconds: 299 }, /Access token 有效期/],
    [{ accessTtlSeconds: 3601 }, /Access token 有效期/],
    [{ refreshTtlSeconds: 599 }, /Refresh token 有效期/],
    [{ refreshTtlSeconds: 2592001 }, /Refresh token 有效期/],
    [{ accessTtlSeconds: 3600, refreshTtlSeconds: 7000 }, /两倍/],
  ];
  for (const [patch, expected] of cases) {
    await expectRejection(
      () => editor.save({ ...base, auth: { ...base.auth, token: { ...base.auth.token, ...patch } } }),
      expected,
    );
  }
  assert.equal(saveCalls, 0);
});

test("凭据寿命缺字段时回填默认值；只改一项时另一项保持不变", async () => {
  const submitted: TenantConfig[] = [];
  const editor = createPolicyHarness({
    load: async () => ({
      ...tenantConfigFixture(),
      // 模拟旧后端：auth 段没有 token 子对象。
      auth: { ...tenantConfigFixture().auth, token: undefined },
    }),
    save: async (config) => { submitted.push(config); return config; },
  });
  const draft = await editor.load();
  assert.deepEqual(draft.auth.token, { accessTtlSeconds: 900, refreshTtlSeconds: 604800 });

  draft.auth.token.accessTtlSeconds = 1200;
  const confirmed = await editor.save(draft);
  assert.equal(confirmed.auth.token.accessTtlSeconds, 1200);
  assert.deepEqual(submitted[0].auth.token, { access_ttl_seconds: 1200, refresh_ttl_seconds: 604800 });
});

test("wire 中两轴布尔缺省或类型不对时按服务端默认归一", async () => {
  const original: TenantConfig = {
    ...tenantConfigFixture(),
    auth: {
      ...tenantConfigFixture().auth,
      captcha_image_enabled: "false" as unknown as boolean,
      captcha_behavior_enabled: undefined as unknown as boolean,
    },
  };
  const wire: TenantConfig[] = [];
  const editor = createPolicyHarness({
    load: async () => original,
    save: async (config) => { wire.push(config); return config; },
  });
  const draft = await editor.load();
  // 图像默认关、行为默认开；两者互不影响，旧互斥模式不再介入。
  assert.equal(draft.auth.captchaImageEnabled, false);
  assert.equal(draft.auth.captchaBehaviorEnabled, true);
  await editor.save(draft);
  assert.equal(wire[0].auth.captcha_image_enabled, false);
  assert.equal(wire[0].auth.captcha_behavior_enabled, true);
});

test("保存失败不替换加载基准，重试仍基于服务端原始配置", async () => {
  const original = tenantConfigFixture();
  const submitted: TenantConfig[] = [];
  let attempts = 0;
  const editor = createPolicyHarness({
    load: async () => original,
    save: async (config) => {
      submitted.push(config);
      attempts++;
      if (attempts === 1) throw new Error("注入失败");
      return { ...config, password: { ...config.password, min_length: 12 } };
    },
  });

  const draft = await editor.load();
  draft.password.minLength = 12;
  draft.auth.captchaImageEnabled = true;
  await expectRejection(() => editor.save(draft), /注入失败/);
  const confirmed = await editor.save(draft);

  assert.equal(confirmed.password.minLength, 12);
  assert.equal(confirmed.auth.captchaImageEnabled, true);
  assert.equal(submitted.length, 2);
  const expectedLogin = { ...original.login, max_sessions: 0, idle_timeout_minutes: 0, absolute_timeout_minutes: 0 };
  assert.deepEqual(submitted[0].login, expectedLogin);
  assert.deepEqual(submitted[1].login, expectedLogin);
});

test("wire 中布尔字段缺省或类型不对时按服务端默认归一", async () => {
  const fixture = tenantConfigFixture();
  // require_mfa 默认关闭；require_verified_email / sso_enabled / allow_register 默认开启。
  const editor = createPolicyHarness({
    load: async () => ({
      ...fixture,
      auth: {
        ...fixture.auth,
        require_mfa: "true" as unknown as boolean,
        require_verified_email: undefined,
        sso_enabled: undefined,
        allow_register: undefined,
      },
    }),
    save: async (config) => config,
  });
  const draft = await editor.load();
  assert.equal(draft.auth.requireMfa, false);
  assert.equal(draft.auth.requireVerifiedEmail, true);
  assert.equal(draft.auth.ssoEnabled, true);
  assert.equal(draft.auth.allowRegister, true);

  const enabled = createPolicyHarness({
    load: async () => ({
      ...fixture,
      auth: { ...fixture.auth, require_mfa: true, sso_enabled: false, allow_register: false },
    }),
    save: async (config) => config,
  });
  const explicit = await enabled.load();
  assert.equal(explicit.auth.requireMfa, true);
  assert.equal(explicit.auth.ssoEnabled, false);
  assert.equal(explicit.auth.allowRegister, false);
});

test("wire 缺少 login 段字段时回填服务端默认值，behavior_captcha_after 0 保持为关闭", async () => {
  const fixture = tenantConfigFixture();
  const editor = createPolicyHarness({
    load: async () => ({
      ...fixture,
      password: { ...fixture.password, reset_token_ttl_minutes: undefined as unknown as number },
      // 旧后端只返回四个锁定字段。
      login: {
        behavior_captcha_after: 0, max_failures: 5, lock_minutes: 15, backoff_factor: 2,
        mfa_challenge_ttl_seconds: undefined as unknown as number,
        mfa_challenge_max_attempts: undefined as unknown as number,
      },
    }),
    save: async (config) => config,
  });
  const draft = await editor.load();
  assert.equal(draft.password.resetTokenTtlMinutes, 15);
  assert.equal(draft.login.mfaChallengeTtlSeconds, 300);
  assert.equal(draft.login.mfaChallengeMaxAttempts, 5);
  assert.equal(draft.login.behaviorCaptchaAfter, 0, "0 表示关闭，不能被回填成 3");
});

test("高级 JSON 在请求前校验；未编辑字段与保留声明规则保持权威", async () => {
  const original: TenantConfig = {
    ...tenantConfigFixture(),
    auth: {
      ...tenantConfigFixture().auth,
      features: { passkey: true },
      custom_claims: { tier: "gold" },
      password_grant: false,
      unknown_kept: "wire",
    },
  };
  const saved: TenantConfig[] = [];
  const editor = createPolicyHarness({
    load: async () => original,
    save: async (config) => { saved.push(config); return config; },
  });
  const base = await editor.load();

  const invalid: Array<[Partial<PolicyDraft["advanced"]>, RegExp]> = [
    [{ featuresJSON: "[1]" }, /JSON 对象/],
    [{ featuresJSON: "{\"flag\":1}" }, /布尔值/],
    [{ featuresJSON: "{\"   \":true}" }, /64/],
    [{ customClaimsJSON: "null" }, /JSON 对象/],
    [{ customClaimsJSON: "{\"dept\":1}" }, /字符串/],
    [{ customClaimsJSON: "{\"roles\":\"x\"}" }, /保留名称/],
  ];
  for (const [patch, expected] of invalid) {
    await expectRejection(
      () => editor.save({ ...base, advanced: { ...base.advanced, ...patch } }),
      expected,
    );
  }
  assert.equal(saved.length, 0);

  const confirmed = await editor.save({
    ...base,
    advanced: {
      featuresJSON: JSON.stringify({ new_ui: true }, null, 2),
      customClaimsJSON: JSON.stringify({ department: "rd" }, null, 2),
    },
  });
  assert.equal(saved.length, 1);
  assert.deepEqual(saved[0].auth.features, { new_ui: true });
  assert.deepEqual(saved[0].auth.custom_claims, { department: "rd" });
  assert.equal(saved[0].auth.password_grant, false);
  assert.equal(saved[0].auth.unknown_kept, "wire");
  assert.deepEqual(confirmed.advanced.featuresJSON, JSON.stringify({ new_ui: true }, null, 2));
});

test("previewCustomClaims 只对合法草稿给出 token 片段", () => {
  assert.deepEqual(previewCustomClaims(""), { kind: "empty" });
  assert.deepEqual(previewCustomClaims("   "), { kind: "empty" });
  // 空对象等价于「没有声明」，不该在预览里伪造一个空 custom。
  assert.deepEqual(previewCustomClaims("{}"), { kind: "empty" });
  for (const invalid of ["[1]", "null", "{\"dept\":1}", "{\"roles\":\"x\"}", "not json"]) {
    assert.deepEqual(previewCustomClaims(invalid), { kind: "invalid" }, invalid);
  }
  const ready = previewCustomClaims('{"department":"rd","tier":"gold"}');
  assert.equal(ready.kind, "ready");
  const json = ready.kind === "ready" ? ready.json : "";
  assert.deepEqual(JSON.parse(json), { custom: { department: "rd", tier: "gold" } });
});

test("验证码行为类型、难度与有效期 round-trip", async () => {
  const base = tenantConfigFixture();
  const original: TenantConfig = {
    ...base,
    auth: {
      ...base.auth,
      captcha_behavior_enabled: true,
      captcha_behavior_type: "rotate",
      captcha_ttl_seconds: 120,
    },
  };
  const saved: TenantConfig[] = [];
  const editor = createPolicyHarness({
    load: async () => original,
    save: async (config) => { saved.push(config); return config; },
  });
  const draft = await editor.load();
  assert.equal(draft.auth.captchaBehaviorType, "rotate");
  assert.equal(draft.auth.captchaTtlSeconds, 120);

  const next = {
    ...draft,
    auth: {
      ...draft.auth,
      captchaBehaviorType: "slide" as const,
      captchaImageDifficulty: "high" as const,
      captchaTtlSeconds: 90,
    },
  };
  await editor.save(next);
  assert.equal(saved[0].auth.captcha_behavior_type, "slide");
  assert.equal(saved[0].auth.captcha_image_difficulty, "high");
  assert.equal(saved[0].auth.captcha_ttl_seconds, 90);
});

test("未知枚举归一为服务端默认，TTL 非整数按默认处理", async () => {
  const base = tenantConfigFixture();
  const editor = createPolicyHarness({
    load: async () => ({
      ...base,
      auth: {
        ...base.auth,
        captcha_behavior_type: "drag" as never,
        captcha_image_difficulty: "extreme" as never,
        captcha_ttl_seconds: Number.NaN,
      },
    }),
    save: async (config) => config,
  });
  const draft = await editor.load();
  assert.equal(draft.auth.captchaBehaviorType, "click");
  assert.equal(draft.auth.captchaImageDifficulty, "low");
  assert.equal(draft.auth.captchaTtlSeconds, 300);
});

test("非法行为类型、难度与越界 TTL 在写请求之前被拒绝", async () => {
  const base = await createPolicyHarness({
    load: async () => tenantConfigFixture(),
    save: async (config) => config,
  }).load();
  for (const [patch, expected] of [
    [{ captchaBehaviorType: "drag" as never }, /行为类型/],
    [{ captchaImageDifficulty: "extreme" as never }, /难度/],
    [{ captchaTtlSeconds: 59 }, /验证码有效期/],
    [{ captchaTtlSeconds: 601 }, /验证码有效期/],
    [{ captchaTtlSeconds: 120.5 }, /验证码有效期/],
  ] as const) {
    const message = validate({ ...base, auth: { ...base.auth, ...patch } });
    assert.ok(message && expected.test(message), `unexpected result for ${JSON.stringify(patch)}: ${message}`);
  }
});

test("独立开关不互相清空另一组参数", async () => {
  const wire: TenantConfig[] = [];
  const editor = createPolicyHarness({
    load: async () => tenantConfigFixture(),
    save: async (config) => { wire.push(config); return config; },
  });
  const base = await editor.load();
  const withBehavior = { ...base, auth: { ...base.auth, captchaBehaviorEnabled: true, captchaBehaviorType: "rotate" as const } };
  const toggleImage = { ...withBehavior, auth: { ...withBehavior.auth, captchaImageEnabled: true } };
  await editor.save(toggleImage);
  assert.equal(wire[0].auth.captcha_image_enabled, true);
  assert.equal(wire[0].auth.captcha_behavior_enabled, true);
  assert.equal(wire[0].auth.captcha_behavior_type, "rotate");

  const offBoth = { ...base, auth: { ...base.auth, captchaImageEnabled: false, captchaBehaviorEnabled: false } };
  await editor.save(offBoth);
  // 两个开关都关时仍保留各组的参数，后台高风险入口需要图像兜底。
  assert.equal(wire[1].auth.captcha_image_enabled, false);
  assert.equal(wire[1].auth.captcha_behavior_enabled, false);
  assert.equal(wire[1].auth.captcha_behavior_type, base.auth.captchaBehaviorType);
  assert.equal(wire[1].auth.captcha_image_difficulty, base.auth.captchaImageDifficulty);
});

test("行为关闭时隐藏的越界阈值不阻断保存，写回前归一为 0", async () => {
  const fixture = tenantConfigFixture();
  const original: TenantConfig = {
    ...fixture,
    auth: { ...fixture.auth, captcha_behavior_enabled: false },
    login: { ...fixture.login, behavior_captcha_after: 25 },
  };
  const saved: TenantConfig[] = [];
  const editor = createPolicyHarness({
    load: async () => original,
    save: async (config) => { saved.push(config); return config; },
  });
  const draft = await editor.load();
  assert.equal(draft.auth.captchaBehaviorEnabled, false);
  assert.equal(draft.login.behaviorCaptchaAfter, 25);

  await editor.save(draft);
  assert.equal(saved.length, 1);
  assert.equal(saved[0].login.behavior_captcha_after, 0);
});
